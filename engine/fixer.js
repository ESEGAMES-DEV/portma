// ================================================================
// PORTMAN ENGINE — fixer.js
// Fixes ports in wrong ranges
// PM2: pm2 restart --update-env (PORT injected, never touches .env)
// Docker: docker stop/rm/run with new host port
// Compose: update docker-compose.yml ports, docker-compose up -d
// ================================================================

const { exec } = require("child_process");
const fs       = require("fs");
const yaml     = require("js-yaml");
const reg      = require("./registry");
const scanner  = require("./scanner");
const cfg      = require("../config");
const watcher  = require("./watcher");

function run(cmd) {
  return new Promise((resolve, reject) => {
    exec(cmd, { maxBuffer: 1024 * 1024 * 5 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout?.trim() || "");
    });
  });
}

// ── Reload Nginx ──────────────────────────────────────────────
async function reloadNginx() {
  await scanner.sudoExec("nginx -t");
  await scanner.sudoExec("systemctl reload nginx");
}

// ── Fix a single PM2 app ──────────────────────────────────────
async function fixPM2App(appEntry, newPort, portmanPassword) {
  const log = [];
  const { name, port: oldPort } = appEntry;

  log.push(`[fix] ${name}: ${oldPort} → ${newPort} (PM2)`);

  // Restart with PORT injected as environment variable
  // NOTE: We never touch .env — PORT env variable overrides it at runtime
  try {
    await run(`pm2 restart "${name}" --update-env -- PORT=${newPort}`);
    log.push(`[pm2] Restarted '${name}' with PORT=${newPort}`);
  } catch (e) {
    // Fallback: stop and start fresh with env prefix
    try {
      await run(`pm2 stop "${name}"`);
      await run(`PORT=${newPort} pm2 restart "${name}" --update-env`);
      log.push(`[pm2] Restarted '${name}' via stop/start with PORT=${newPort}`);
    } catch (e2) {
      log.push(`[pm2][warn] Could not restart automatically: ${e2.message}`);
      log.push(`[pm2][manual] Run: PORT=${newPort} pm2 restart "${name}" --update-env`);
    }
  }

  // Update Nginx config if it references old port
  const nginxUpdated = await updateNginxPort(oldPort, newPort);
  if (nginxUpdated.length > 0) {
    log.push(...nginxUpdated);
    try {
      await reloadNginx();
      log.push("[nginx] Reloaded successfully.");
    } catch (e) {
      log.push(`[nginx][warn] Reload failed: ${e.message}`);
    }
  }

  // Update registry
  const registry = reg.loadRegistry(portmanPassword);
  reg.upsertApp(registry, { ...appEntry, port: newPort, status: "active" });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("PORT_FIXED", { name, oldPort, newPort, runtime: "pm2" });
  await watcher.sendPortEvent("moved", { port: newPort, appName: name, category: appEntry.category, runtime: "pm2" });

  log.push(`[registry] Updated ${name} → port ${newPort}`);
  return log;
}

// ── Fix a Docker container ────────────────────────────────────
async function fixDockerApp(appEntry, newPort, portmanPassword) {
  const log = [];
  const { name, port: oldPort, internalPort } = appEntry;
  const containerPort = internalPort || 3000;

  log.push(`[fix] ${name}: ${oldPort} → ${newPort} (Docker)`);

  try {
    // Get current image from running container
    const image = await run(`docker inspect --format='{{.Config.Image}}' ${name}`);
    const envs  = await run(`docker inspect --format='{{range .Config.Env}}{{.}},{{end}}' ${name}`);

    // Stop and remove old container
    await run(`docker stop ${name}`);
    await run(`docker rm ${name}`);
    log.push(`[docker] Removed old container '${name}' (port ${oldPort})`);

    // Restart with new host port
    await run(`docker run -d --name "${name}" -p ${newPort}:${containerPort} --restart always ${image}`);
    log.push(`[docker] Started '${name}' on port ${newPort}→${containerPort}`);
  } catch (e) {
    log.push(`[docker][error] ${e.message}`);
    return log;
  }

  // Update Nginx
  const nginxUpdated = await updateNginxPort(oldPort, newPort);
  if (nginxUpdated.length > 0) {
    log.push(...nginxUpdated);
    try { await reloadNginx(); log.push("[nginx] Reloaded."); } catch {}
  }

  // Update registry
  const registry = reg.loadRegistry(portmanPassword);
  reg.upsertApp(registry, { ...appEntry, port: newPort, status: "active" });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("PORT_FIXED", { name, oldPort, newPort, runtime: "docker" });
  await watcher.sendPortEvent("moved", { port: newPort, appName: name, category: appEntry.category, runtime: "docker" });

  log.push(`[registry] Updated ${name} → port ${newPort}`);
  return log;
}

// ── Fix a Docker Compose service ──────────────────────────────
async function fixComposeApp(appEntry, newPort, portmanPassword) {
  const log = [];
  const { name, port: oldPort, workingDir, internalPort } = appEntry;
  const containerPort = internalPort || 3000;

  log.push(`[fix] ${name}: ${oldPort} → ${newPort} (Compose)`);

  // Find docker-compose.yml
  const composePath = workingDir
    ? `${workingDir}/docker-compose.yml`
    : null;

  if (!composePath || !fs.existsSync(composePath)) {
    log.push(`[compose][error] docker-compose.yml not found for '${name}'`);
    return log;
  }

  try {
    const doc = yaml.load(fs.readFileSync(composePath, "utf8"));
    if (!doc.services?.[name]) {
      log.push(`[compose][error] Service '${name}' not found in compose file`);
      return log;
    }

    doc.services[name].ports = [`${newPort}:${containerPort}`];

    const tmpPath = composePath + ".tmp";
    fs.writeFileSync(tmpPath, yaml.dump(doc, { lineWidth: 120 }));
    fs.renameSync(tmpPath, composePath);
    log.push(`[compose] Updated ${composePath}`);

    await run(`cd "${workingDir}" && docker-compose up -d --no-deps ${name}`);
    log.push(`[compose] Restarted '${name}' on port ${newPort}`);
  } catch (e) {
    log.push(`[compose][error] ${e.message}`);
    return log;
  }

  // Update Nginx
  const nginxUpdated = await updateNginxPort(oldPort, newPort);
  if (nginxUpdated.length > 0) {
    log.push(...nginxUpdated);
    try { await reloadNginx(); log.push("[nginx] Reloaded."); } catch {}
  }

  // Update registry
  const registry = reg.loadRegistry(portmanPassword);
  reg.upsertApp(registry, { ...appEntry, port: newPort, status: "active" });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("PORT_FIXED", { name, oldPort, newPort, runtime: "compose" });
  await watcher.sendPortEvent("moved", { port: newPort, appName: name, category: appEntry.category, runtime: "compose" });

  log.push(`[registry] Updated ${name} → port ${newPort}`);
  return log;
}

// ── Update Nginx configs ──────────────────────────────────────
async function updateNginxPort(oldPort, newPort) {
  const log = [];
  try {
    const files = await scanner.sudoExec(
      `grep -rl ":${oldPort}" /etc/nginx/sites-available/ 2>/dev/null || true`
    );
    for (const f of files.trim().split("\n").filter(Boolean)) {
      await scanner.sudoExec(`sed -i 's/:${oldPort}/:${newPort}/g' ${f}`);
      log.push(`[nginx] Updated ${f}: :${oldPort} → :${newPort}`);
    }
  } catch { /* nginx may not be installed */ }
  return log;
}

// ── Full fix pass (all wrong-range apps) ─────────────────────
async function runFullFix(portmanPassword) {
  const registry  = reg.loadRegistry(portmanPassword);
  const ports     = await scanner.scanPorts(registry);
  const toFix     = ports.filter((p) => p.status === "wrong_range" && p.appName);
  const fullLog   = [];

  if (toFix.length === 0) {
    return ["[ok] All ports are in the correct ranges. Nothing to fix."];
  }

  for (const p of toFix) {
    try {
      const next  = await scanner.nextAvailablePort(p.expectedCategory);
      const entry = reg.getApp(registry, p.port) || {
        name:       p.appName,
        port:       p.port,
        category:   p.category,
        runtime:    p.runtime || "pm2",
        workingDir: null,
        internalPort: p.internalPort || null,
      };

      let log;
      if (p.runtime === "docker") {
        log = await fixDockerApp(entry, next.port, portmanPassword);
      } else if (p.runtime === "compose") {
        log = await fixComposeApp(entry, next.port, portmanPassword);
      } else {
        log = await fixPM2App(entry, next.port, portmanPassword);
      }

      fullLog.push(...log);
    } catch (e) {
      fullLog.push(`[error] Could not fix '${p.appName}': ${e.message}`);
    }
  }

  return fullLog;
}

module.exports = { fixPM2App, fixDockerApp, fixComposeApp, runFullFix, reloadNginx };
