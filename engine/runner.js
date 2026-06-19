// ================================================================
// PORTMAN ENGINE — runner.js
// Wraps PM2 / Docker / Docker Compose launches
// Injects PORT as environment variable (never touches .env)
// Detects hardcoded ports before launch
// Auto-registers app in encrypted registry on success
// ================================================================

const { exec, spawn } = require("child_process");
const path   = require("path");
const fs     = require("fs");
const yaml   = require("js-yaml");
const cfg    = require("../config");
const reg    = require("./registry");
const scanner = require("./scanner");
const detector = require("./detector");
const watcher = require("./watcher");

// ── Internal exec helper ──────────────────────────────────────
function run(cmd) {
  return new Promise((resolve, reject) => {
    exec(cmd, { maxBuffer: 1024 * 1024 * 5 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout?.trim() || "");
    });
  });
}

// ── Wait until a port is listening (max 30s) ─────────────────
async function waitForPort(port, timeoutMs = 30000) {
  const net   = require("net");
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const open = await new Promise((resolve) => {
      const sock = new net.Socket();
      sock.setTimeout(500);
      sock.once("connect", () => { sock.destroy(); resolve(true); });
      sock.once("error",   () => { sock.destroy(); resolve(false); });
      sock.once("timeout", () => { sock.destroy(); resolve(false); });
      sock.connect(port, "127.0.0.1");
    });
    if (open) return true;
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

// ── PM2 launcher ──────────────────────────────────────────────
async function launchPM2({ name, port, entryFile, useNpm, npmScript, workingDir, language }) {
  // Build PM2 command
  let pm2Cmd;
  if (useNpm) {
    // npm start (or custom script)
    const script = npmScript || "start";
    pm2Cmd = `pm2 start npm --name "${name}" -- ${script}`;
  } else {
    // Direct node/python/php/ruby/go execution
    pm2Cmd = `pm2 start ${entryFile} --name "${name}"`;
  }

  // Inject PORT via --env or environment prefix
  // PM2 supports: pm2 start app.js --env production
  // But the cleanest cross-language way is env prefix in the shell
  const fullCmd = `cd "${workingDir}" && PORT=${port} ${pm2Cmd}`;

  await run(fullCmd);

  // Wait for process to be listening
  const alive = await waitForPort(port);
  if (!alive) {
    // Try to get PM2 error log
    let logs = "";
    try { logs = await run(`pm2 logs ${name} --lines 20 --nostream 2>&1`); } catch {}
    await run(`pm2 delete ${name}`).catch(() => {});
    throw new Error(`App '${name}' did not bind to port ${port} within 30s.\nLogs:\n${logs}`);
  }

  await run("pm2 save");

  // Retrieve PID so it can be stored in registry for conflict detection (Change 4)
  let pid = null;
  try {
    const jlistRaw = await new Promise((resolve, reject) => {
      exec("pm2 jlist", { maxBuffer: 1024 * 1024 * 5 }, (err, stdout) => {
        if (err) return reject(err);
        resolve(stdout);
      });
    });
    const entries  = JSON.parse(jlistRaw);
    const entry    = entries.find((a) => a.name === name);
    pid = entry?.pid || null;
  } catch {}

  return { success: true, port, runtime: "pm2", pid };
}

// ── Docker launcher ───────────────────────────────────────────
async function launchDocker({ name, port, image, internalPort, workingDir, extraArgs }) {
  const hostPort      = port;
  const containerPort = internalPort || 3000;
  const args          = extraArgs || "";

  const cmd = `docker run -d \
    --name "${name}" \
    -p ${hostPort}:${containerPort} \
    --restart always \
    ${args} \
    ${image}`;

  await run(cmd);

  const alive = await waitForPort(hostPort);
  if (!alive) {
    try { await run(`docker rm -f ${name}`); } catch {}
    throw new Error(`Docker container '${name}' did not bind to port ${hostPort} within 30s.`);
  }

  return { success: true, port: hostPort, runtime: "docker" };
}

// ── Docker Compose launcher ───────────────────────────────────
async function launchCompose({ name, port, composePath, internalPort, workingDir }) {
  // Read existing compose file
  const fullPath = composePath || `${workingDir}/docker-compose.yml`;
  if (!fs.existsSync(fullPath)) {
    throw new Error(`docker-compose.yml not found at ${fullPath}`);
  }

  const composeDoc = yaml.load(fs.readFileSync(fullPath, "utf8"));
  if (!composeDoc.services?.[name]) {
    throw new Error(`Service '${name}' not found in ${fullPath}`);
  }

  const service       = composeDoc.services[name];
  const containerPort = internalPort || extractComposeInternalPort(service) || 3000;

  // Update ports mapping — portman owns the host side
  service.ports = [`${port}:${containerPort}`];
  service.restart = service.restart || "always";

  // Write back atomically
  const tmpPath = fullPath + ".tmp";
  fs.writeFileSync(tmpPath, yaml.dump(composeDoc, { lineWidth: 120 }));
  fs.renameSync(tmpPath, fullPath);

  await run(`cd "${workingDir}" && docker-compose up -d --no-deps ${name}`);

  const alive = await waitForPort(port);
  if (!alive) {
    throw new Error(`Compose service '${name}' did not bind to port ${port} within 30s.`);
  }

  return { success: true, port, runtime: "compose" };
}

// Extract internal port from existing compose service definition
function extractComposeInternalPort(service) {
  if (!service.ports?.length) return null;
  const first = String(service.ports[0]);
  const m = first.match(/:?(\d+)(?:\/\w+)?$/);
  return m ? parseInt(m[1]) : null;
}

const _APP_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;

// ── Main portman run entry point ──────────────────────────────
async function portmanRun(options, portmanPassword) {
  const {
    name,
    category,
    runtime,       // pm2 | docker | compose
    entryFile,     // server.js / main.py / etc. (null for npm)
    useNpm,        // true if npm start
    npmScript,     // "start" or custom
    workingDir,
    image,         // Docker image name
    internalPort,  // Docker container-side port
    composePath,   // path to docker-compose.yml
    extraArgs,     // extra docker run args
    language: forcedLanguage,
  } = options;

  const log = [];
  const cwd = workingDir || process.cwd();

  if (!name || !_APP_NAME_RE.test(name)) {
    return { success: false, log: ["[error] Invalid app name. Use only letters, numbers, hyphens, underscores (max 64 chars)."] };
  }

  // ── Step 1: Detect language ─────────────────────────────────
  const language = forcedLanguage || cfg.detectLanguage(entryFile);
  // For npm launches, default to 'node' since npm only runs Node.js
  const resolvedLanguage = language || (useNpm ? 'node' : null);
  log.push(`[detect] Runtime: ${runtime}, Language: ${resolvedLanguage || "unknown"}`);

  // ── Step 2: Scan for hardcoded ports (skip for Docker) ──────
  if (runtime !== "docker" && runtime !== "compose") {
    const result = detector.detectHardcodedPorts(cwd, entryFile, language);
    for (const w of result.warnings) log.push(`[warn] ${w}`);

    if (result.blocked) {
      log.push(`[blocked] ${result.message}`);
      return { success: false, blocked: true, log };
    }

    log.push("[detect] Port scan passed.");
  } else {
    log.push("[detect] Docker runtime — skipping source scan.");
  }

  // ── Step 3: Get next available port ─────────────────────────
  let assignedPort;
  try {
    const next = await scanner.nextAvailablePort(category);
    assignedPort = next.port;
    log.push(`[port] Assigned port ${assignedPort} (${category} range)`);
  } catch (e) {
    return { success: false, log: [...log, `[error] ${e.message}`] };
  }

  // ── Step 4: Reserve port in registry immediately ─────────────
  const registry = reg.loadRegistry(portmanPassword);
  reg.upsertApp(registry, {
    name, port: assignedPort, category,
    runtime, language: resolvedLanguage,
    entryFile: entryFile || null,
    workingDir: cwd,
    internalPort: internalPort || null,
    status: "reserved",
  });
  reg.saveRegistry(registry, portmanPassword);
  log.push(`[registry] Reserved port ${assignedPort} for '${name}'`);

  // ── Step 5: Launch ───────────────────────────────────────────
  try {
    let result;

    if (runtime === "docker") {
      result = await launchDocker({ name, port: assignedPort, image, internalPort, workingDir: cwd, extraArgs });
    } else if (runtime === "compose") {
      result = await launchCompose({ name, port: assignedPort, composePath, internalPort, workingDir: cwd });
    } else {
      // PM2
      result = await launchPM2({
        name, port: assignedPort, entryFile,
        useNpm, npmScript, workingDir: cwd, language,
      });
    }

    // ── Step 6: Confirm and activate in registry ──────────────
    const reg2 = reg.loadRegistry(portmanPassword);
    reg.upsertApp(reg2, {
      name, port: assignedPort, category,
      runtime, language: resolvedLanguage,
      entryFile: entryFile || null,
      workingDir: cwd,
      internalPort: internalPort || null,
      pid: result.pid || null,
      status: "active",
    });
    reg.saveRegistry(reg2, portmanPassword);
    reg.audit("APP_LAUNCHED", { name, port: assignedPort, runtime, language });
    // Feature 2: push port event to mobile
    await watcher.sendPortEvent("registered", {
      port:     assignedPort,
      appName:  name,
      category,
      runtime,
    });

    log.push(`[ok] '${name}' is live on port ${assignedPort}`);
    return { success: true, port: assignedPort, log };

  } catch (e) {
    // Launch failed — mark as inactive, free the port reservation
    try {
      const reg3 = reg.loadRegistry(portmanPassword);
      reg.setAppStatus(reg3, name, "inactive");
      reg.saveRegistry(reg3, portmanPassword);
    } catch {}

    reg.audit("APP_LAUNCH_FAIL", { name, port: assignedPort, error: e.message });
    log.push(`[error] Launch failed: ${e.message}`);
    return { success: false, log };
  }
}

module.exports = { portmanRun, launchPM2, launchDocker, launchCompose };
