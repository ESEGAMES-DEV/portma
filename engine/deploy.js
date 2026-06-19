// ================================================================
// PORTMAN ENGINE — deploy.js
// Deploy types: pm2 | docker | static | bare
// Each type: setup → port assign → nginx → dns → ssl
// Nginx config written with sanitized inputs
// Docker: smart .env search, shared-infra network, compose port update
// ================================================================

const { exec } = require("child_process");
const fs       = require("fs");
const path     = require("path");
const yaml     = require("js-yaml");
const crypto   = require("crypto");
const reg      = require("./registry");
const scanner  = require("./scanner");
const runner   = require("./runner");
const cf       = require("./cloudflare");

// ── Internal exec ─────────────────────────────────────────────
function run(cmd, opts = {}) {
  return new Promise((resolve, reject) => {
    exec(cmd, { maxBuffer: 1024 * 1024 * 10, ...opts }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout?.trim() || "");
    });
  });
}

// ── Sanitize domain for Nginx config (prevent injection) ──────
function sanitizeDomain(domain) {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9\-_.]*\.[a-zA-Z]{2,}$/.test(domain)) {
    throw new Error(`Invalid domain '${domain}'.`);
  }
  return domain.toLowerCase();
}

// ── Nginx config templates ────────────────────────────────────
function nginxProxyConfig(domain, port) {
  return `server {
    listen 80;
    server_name ${domain};

    location / {
        proxy_pass http://localhost:${port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
    }
}
`;
}

function nginxStaticConfig(domain, distPath) {
  return `server {
    listen 80;
    server_name ${domain};

    root ${distPath};
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location ~* \\.(js|css|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf)$ {
        expires 1y;
        add_header Cache-Control "public, immutable";
    }
}
`;
}

// ── Write Nginx config and enable it ─────────────────────────
async function writeNginxConfig(domain, configContent, log) {
  const safeDomain   = sanitizeDomain(domain);
  const availPath    = `/etc/nginx/sites-available/${safeDomain}`;
  const enabledPath  = `/etc/nginx/sites-enabled/${safeDomain}`;
  const tmpPath      = `/tmp/portman_nginx_${crypto.randomBytes(4).toString("hex")}`;

  // Write to temp, copy with sudo
  fs.writeFileSync(tmpPath, configContent, { mode: 0o644 });
  await scanner.sudoExec(`cp "${tmpPath}" "${availPath}"`);
  fs.unlinkSync(tmpPath);
  log(`[nginx] Config written to ${availPath}`);

  // Symlink if not already enabled
  try {
    await scanner.sudoExec(`ln -s "${availPath}" "${enabledPath}"`);
    log(`[nginx] Enabled site.`);
  } catch {
    log(`[nginx] Site already enabled (symlink exists).`);
  }

  // Remove default nginx site if it exists (it blocks virtual host matching)
  try {
    await scanner.sudoExec("rm -f /etc/nginx/sites-enabled/default");
  } catch {}

  // Test config
  try {
    await scanner.sudoExec(`nginx -t`);
    log(`[nginx] ✓ Config test passed.`);
  } catch (e) {
    throw new Error(`Nginx config test failed: ${e.message}`);
  }

  // Reload
  await scanner.sudoExec(`systemctl reload nginx`);
  log(`[nginx] ✓ Nginx reloaded.`);
}

// ── Smart .env finder for Docker apps ────────────────────────
// Checks root, then one level deep. Returns path or null.
function findEnvFile(baseDir) {
  // 1. Root level
  const rootEnv = path.join(baseDir, ".env");
  if (fs.existsSync(rootEnv)) return rootEnv;

  // 2. One level deep — any subfolder
  try {
    const entries = fs.readdirSync(baseDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if ([".git", "node_modules", "vendor", "dist", ".next"].includes(entry.name)) continue;
      const candidate = path.join(baseDir, entry.name, ".env");
      if (fs.existsSync(candidate)) return candidate;
    }
  } catch {}

  return null;
}

// ── Health check — curl the deployed domain ───────────────────
async function healthCheck(domain, log) {
  log(`[health] Checking https://${domain}...`);
  try {
    const out = await run(`curl -s -o /dev/null -w "%{http_code}" --max-time 10 https://${domain}`);
    const code = parseInt(out);
    if (code >= 200 && code < 400) {
      log(`[health] ✓ Site responding with HTTP ${code}`);
      return true;
    }
    log(`[health][warn] Site returned HTTP ${code} — may need a moment to warm up.`);
    return false;
  } catch (e) {
    log(`[health][warn] Could not reach site: ${e.message}`);
    return false;
  }
}

// ── SSL pipeline (shared across all deploy types) ─────────────
async function runSSL({ domain, portmanPassword, log }) {
  const config   = reg.loadConfig();
  const sslEmail = config.sslEmail || null;
  if (!sslEmail) {
    log("[ssl][warn] No SSL email configured — certbot will register without email. Set one with: portman config --key ssl-email --value your@email.com");
  }
  await cf.installSSL({
    domain,
    portmanPassword,
    sslEmail,
    onLog: log,
  });
}

async function validateDNSForDeploy({ safeDomain, portmanPassword, log }) {
  try {
    const cfToken = cf.getCFToken(portmanPassword);
    if (cfToken) {
      log(`[dns] Validating DNS for ${safeDomain}...`);
      const config = reg.loadConfig();
      const dnsResult = await cf.validateDNS({
        domain:  safeDomain,
        vpsIPv4: config.vpsIp   || null,
        vpsIPv6: config.vpsIPv6 || null,
        token:   cfToken,
      });
      for (const check of dnsResult.checks) {
        log(`[dns] ${check.ok ? "✓" : "✗"} ${check.check}: ${check.detail}`);
      }
      if (!dnsResult.ok) {
        throw new Error(
          `DNS validation failed:\n${dnsResult.errors.join("\n")}\n` +
          `Fix the DNS records in Cloudflare before deploying.`
        );
      }
      if (dnsResult.autoCreated) {
        log(`[dns] ✓ A record created automatically in Cloudflare.`);
      } else if (dnsResult.autoUpdated) {
        log(`[dns] ✓ A record updated automatically in Cloudflare.`);
      } else {
        log(`[dns] ✓ DNS validation passed.`);
      }
    } else {
      log(`[dns][skip] No Cloudflare token configured — skipping DNS validation.`);
    }
  } catch (e) {
    if (e.message.includes("DNS validation failed")) throw e;
    log(`[dns][warn] DNS validation skipped: ${e.message}`);
  }
}

// ════════════════════════════════════════════════════════════
// DEPLOY — PM2
// ════════════════════════════════════════════════════════════

async function deployPM2({ name, dir, domain, category, portmanPassword }, onLog) {
  const log = (msg) => onLog(msg);
  const absDir = path.resolve(dir);

  log(`[deploy:pm2] Starting deploy for '${name}' → ${domain}`);

  // 1. Verify directory
  if (!fs.existsSync(absDir)) {
    throw new Error(`Directory not found: ${absDir}`);
  }

  // 2. Check package.json
  if (!fs.existsSync(path.join(absDir, "package.json"))) {
    throw new Error(`No package.json found in ${absDir}. Is this a Node.js app?`);
  }

  // 3. Check node_modules — developer must install first
  if (!fs.existsSync(path.join(absDir, "node_modules"))) {
    throw new Error(
      `node_modules not found in ${absDir}.\n` +
      `Run 'npm install' in your app directory first, then retry.`
    );
  }
  log(`[deploy:pm2] ✓ node_modules found.`);

  // 4. Smart .env check — warn but don't stop
  const envFile = findEnvFile(absDir);
  if (!envFile) {
    log(`[deploy:pm2][warn] No .env file found in ${absDir}. App may fail to start without it.`);
  } else {
    log(`[deploy:pm2] ✓ Found .env at ${envFile}`);
  }

  // 5. Port detection + launch via existing runner
  log(`[deploy:pm2] Assigning port and launching via PM2...`);
  const runResult = await runner.portmanRun({
    name,
    category,
    runtime:    "pm2",
    useNpm:     true,
    npmScript:  "start",
    workingDir: absDir,
    language:   "node",
  }, portmanPassword);

  for (const line of runResult.log) log(line);

  if (!runResult.success) {
    throw new Error(`PM2 launch failed. See log above.`);
  }

  const assignedPort = runResult.port;
  log(`[deploy:pm2] ✓ App running on port ${assignedPort}`);

  // 6. DNS validation (if Cloudflare token configured)
  const safeDomain = sanitizeDomain(domain);
  try {
    const cfToken = cf.getCFToken(portmanPassword);
    if (cfToken) {
      log(`[dns] Validating DNS for ${safeDomain}...`);
      const config  = reg.loadConfig();
      const dnsResult = await cf.validateDNS({
        domain:  safeDomain,
        vpsIPv4: config.vpsIp   || null,
        vpsIPv6: config.vpsIPv6 || null,
        token:   cfToken,
      });
      for (const check of dnsResult.checks) {
        log(`[dns] ${check.ok ? "✓" : "✗"} ${check.check}: ${check.detail}`);
      }
      if (!dnsResult.ok) {
        throw new Error(
          `DNS validation failed:\n${dnsResult.errors.join("\n")}\n` +
          `Fix the DNS records in Cloudflare before deploying.`
        );
      }
      if (dnsResult.autoCreated) {
        log(`[dns] ✓ A record created automatically in Cloudflare.`);
      } else if (dnsResult.autoUpdated) {
        log(`[dns] ✓ A record updated automatically in Cloudflare.`);
      } else {
        log(`[dns] ✓ DNS validation passed.`);
      }
    } else {
      log(`[dns][warn] No Cloudflare token — skipping DNS validation.`);
      log(`[dns][warn] Make sure ${safeDomain} A record points to your VPS IP.`);
    }
  } catch (e) {
    if (e.message.includes("DNS validation failed")) throw e;
    log(`[dns][warn] DNS check failed: ${e.message} — proceeding anyway.`);
  }

  // 7. Nginx
  const config     = nginxProxyConfig(safeDomain, assignedPort);
  await writeNginxConfig(safeDomain, config, log);

  // 7. SSL
  await runSSL({ domain: safeDomain, portmanPassword, log });

  // 8. Health check
  await healthCheck(safeDomain, log);

  reg.audit("DEPLOY_PM2", { name, domain: safeDomain, port: assignedPort });
  log(`[deploy:pm2] ✓ Deploy complete! → https://${safeDomain}`);

  return { success: true, port: assignedPort, domain: safeDomain };
}

// ════════════════════════════════════════════════════════════
// DEPLOY — DOCKER
// ════════════════════════════════════════════════════════════

async function deployDocker({ dir, domain, category, portmanPassword }, onLog) {
  const log    = (msg) => onLog(msg);
  const absDir = path.resolve(dir);

  log(`[deploy:docker] Starting Docker deploy → ${domain}`);

  // 1. Verify directory and docker-compose.yml
  if (!fs.existsSync(absDir)) {
    throw new Error(`Directory not found: ${absDir}`);
  }

  const composePath = path.join(absDir, "docker-compose.yml");
  if (!fs.existsSync(composePath)) {
    throw new Error(`No docker-compose.yml found in ${absDir}.`);
  }
  log(`[deploy:docker] ✓ docker-compose.yml found.`);

  // 2. Read compose file
  let composeDoc;
  try {
    composeDoc = yaml.load(fs.readFileSync(composePath, "utf8"));
  } catch (e) {
    throw new Error(`Could not parse docker-compose.yml: ${e.message}`);
  }

  const serviceNames = Object.keys(composeDoc.services || {});
  if (!serviceNames.length) throw new Error(`No services found in docker-compose.yml`);

  // Pick primary service (first one, or the one that has ports defined)
  let primaryService = serviceNames.find((s) =>
    composeDoc.services[s].ports?.length > 0
  ) || serviceNames[0];

  log(`[deploy:docker] Primary service: '${primaryService}' (${serviceNames.length} service(s) total)`);

  // 3. Smart .env search — inform user, don't block
  const envFile = findEnvFile(absDir);
  if (!envFile) {
    log(`[deploy:docker][warn] No .env file found anywhere in ${absDir}.`);
    log(`[deploy:docker][warn] If your app needs environment variables, create a .env file first.`);
  } else {
    log(`[deploy:docker] ✓ Found .env at ${envFile}`);
  }

  // 4. Assign host port
  const next = await scanner.nextAvailablePort(category);
  const hostPort = next.port;
  log(`[deploy:docker] Assigned host port: ${hostPort}`);

  // Determine container internal port from existing config or default to 3000
  const service      = composeDoc.services[primaryService];
  let internalPort   = 3000;

  if (service.ports?.length > 0) {
    const existing = String(service.ports[0]);
    const m = existing.match(/:?(\d+)(?:\/\w+)?$/);
    if (m) internalPort = parseInt(m[1]);
  } else if (service.environment?.PORT) {
    internalPort = parseInt(service.environment.PORT) || 3000;
  }

  log(`[deploy:docker] Container internal port: ${internalPort}`);

  // 5. Update docker-compose.yml with assigned port (atomic)
  service.ports = [`${hostPort}:${internalPort}`];

  // Set PORT in environment block too
  if (!service.environment) service.environment = {};
  service.environment.PORT = internalPort;

  // 6. Ensure shared-infra network
  log(`[deploy:docker] Checking shared-infra network...`);
  try {
    await run(`docker network inspect shared-infra`);
    log(`[deploy:docker] ✓ shared-infra network exists.`);
  } catch {
    await run(`docker network create shared-infra`);
    log(`[deploy:docker] ✓ Created shared-infra network.`);
  }

  // Connect local database containers — ONLY when DB-Docker linking is enabled
  // (OFF by default). Apps whose database is external/managed (another VPS, a
  // managed DB reached by a connection string in .env) don't want Portma
  // touching database networking at all. Toggle: `portma config --key
  // db-docker-linking --value on`.
  const dbDockerLinking = !!reg.loadConfig().dbDockerLinking;
  if (dbDockerLinking) {
    for (const container of ["docker-postgres-1", "docker-mysql-1", "docker-redis-1"]) {
      try {
        await run(`docker network connect shared-infra ${container} 2>/dev/null || true`);
      } catch {}
    }
    log(`[deploy:docker] ✓ Local database containers linked to shared-infra.`);
  } else {
    log(`[deploy:docker] DB-Docker linking is OFF (default) — not touching database networking. App uses its own DATABASE_URL.`);
  }

  // 7. Add shared-infra network to the compose service
  if (!composeDoc.networks) composeDoc.networks = {};
  composeDoc.networks["shared-infra"] = { external: true };

  // Add network to every service that doesn't have it
  for (const svcName of serviceNames) {
    const svc = composeDoc.services[svcName];
    if (!svc.networks) svc.networks = [];
    if (!svc.networks.includes("shared-infra")) {
      svc.networks.push("shared-infra");
    }
  }

  // Write compose file atomically
  const tmpCompose = composePath + ".tmp";
  fs.writeFileSync(tmpCompose, yaml.dump(composeDoc, { lineWidth: 120 }));
  fs.renameSync(tmpCompose, composePath);
  log(`[deploy:docker] ✓ docker-compose.yml updated with port ${hostPort}:${internalPort}`);

  // Register port in portman registry
  const registry = reg.loadRegistry(portmanPassword);
  reg.upsertApp(registry, {
    name:         primaryService,
    port:         hostPort,
    category,
    runtime:      "compose",
    language:     "unknown",
    workingDir:   absDir,
    internalPort,
    status:       "reserved",
  });
  reg.saveRegistry(registry, portmanPassword);

  // 8. Build and start (stream output)
  log(`[deploy:docker] Running docker compose up -d --build...`);
  log(`[deploy:docker] (This may take a few minutes for first build)`);

  try {
    const buildOutput = await new Promise((resolve, reject) => {
      exec(
        `cd "${absDir}" && docker compose up -d --build 2>&1`,
        { maxBuffer: 1024 * 1024 * 20, timeout: 300000 }, // 5 min timeout
        (err, stdout) => {
          if (err) return reject(new Error(stdout || err.message));
          resolve(stdout);
        }
      );
    });

    for (const line of buildOutput.split("\n").filter(Boolean)) {
      log(`[docker] ${line}`);
    }
  } catch (e) {
    throw new Error(`Docker compose failed: ${e.message}`);
  }

  // 9. Poll until container is Up (max 120s)
  log(`[deploy:docker] Waiting for container to start...`);
  let started = false;
  for (let i = 0; i < 24; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    try {
      const ps = await run(`cd "${absDir}" && docker compose ps --format json`);
      // Handle both old and new docker compose ps formats
      const containers = ps.trim().split("\n").map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      const primary    = containers.find((c) => c.Service === primaryService || c.Name?.includes(primaryService));
      if (primary && (primary.State === "running" || primary.Status?.includes("Up"))) {
        started = true;
        log(`[deploy:docker] ✓ Container is Up.`);
        break;
      }
    } catch {}
    log(`[deploy:docker] Waiting... (${(i + 1) * 5}s)`);
  }

  if (!started) {
    log(`[deploy:docker][warn] Container may not be running. Check: cd ${absDir} && docker compose ps`);
    log(`[deploy:docker][warn] Check logs: docker compose logs ${primaryService}`);
  }

  // Update registry to active
  const reg2 = reg.loadRegistry(portmanPassword);
  reg.upsertApp(reg2, { name: primaryService, port: hostPort, category, runtime: "compose", workingDir: absDir, internalPort, status: "active" });
  reg.saveRegistry(reg2, portmanPassword);

  // 10. DNS validation
  const safeDomain = sanitizeDomain(domain);
  try {
    const cfToken = cf.getCFToken(portmanPassword);
    if (cfToken) {
      log(`[dns] Validating DNS for ${safeDomain}...`);
      const cfgData  = reg.loadConfig();
      const dnsResult = await cf.validateDNS({
        domain:  safeDomain,
        vpsIPv4: cfgData.vpsIp   || null,
        vpsIPv6: cfgData.vpsIPv6 || null,
        token:   cfToken,
      });
      for (const check of dnsResult.checks) {
        log(`[dns] ${check.ok ? "✓" : "✗"} ${check.check}: ${check.detail}`);
      }
      if (!dnsResult.ok) {
        throw new Error(`DNS validation failed:\n${dnsResult.errors.join("\n")}`);
      }
      if (dnsResult.autoCreated) {
        log(`[dns] ✓ A record created automatically in Cloudflare.`);
      } else if (dnsResult.autoUpdated) {
        log(`[dns] ✓ A record updated automatically in Cloudflare.`);
      } else {
        log(`[dns] ✓ DNS validation passed.`);
      }
    } else {
      log(`[dns][warn] No Cloudflare token — skipping DNS validation.`);
    }
  } catch (e) {
    if (e.message.includes("DNS validation failed")) throw e;
    log(`[dns][warn] DNS check: ${e.message}`);
  }

  // 11. Nginx
  await writeNginxConfig(safeDomain, nginxProxyConfig(safeDomain, hostPort), log);

  // 11. SSL
  await runSSL({ domain: safeDomain, portmanPassword, log });

  // 12. Health check
  await healthCheck(safeDomain, log);

  reg.audit("DEPLOY_DOCKER", { service: primaryService, domain: safeDomain, port: hostPort });
  log(`[deploy:docker] ✓ Deploy complete! → https://${safeDomain}`);

  return { success: true, port: hostPort, domain: safeDomain };
}

// ════════════════════════════════════════════════════════════
// DEPLOY — STATIC
// ════════════════════════════════════════════════════════════

async function deployStatic({ dir, domain, portmanPassword }, onLog) {
  const log    = (msg) => onLog(msg);
  const absDir = path.resolve(dir);

  log(`[deploy:static] Starting static deploy → ${domain}`);

  // 1. Verify directory
  if (!fs.existsSync(absDir)) {
    throw new Error(`Directory not found: ${absDir}`);
  }

  // 2. Check index.html exists
  const indexPath = path.join(absDir, "index.html");
  if (!fs.existsSync(indexPath)) {
    throw new Error(
      `No index.html found in ${absDir}.\n` +
      `Make sure you have run 'npm run build' and are pointing to the dist/ folder.`
    );
  }
  log(`[deploy:static] ✓ index.html found.`);

  // 3. Nginx static config
  const safeDomain = sanitizeDomain(domain);
  const config     = nginxStaticConfig(safeDomain, absDir);
  await writeNginxConfig(safeDomain, config, log);

  // 4. SSL
  await runSSL({ domain: safeDomain, portmanPassword, log });

  // 5. Health check
  await healthCheck(safeDomain, log);

  reg.audit("DEPLOY_STATIC", { domain: safeDomain, dir: absDir });
  log(`[deploy:static] ✓ Deploy complete! → https://${safeDomain}`);

  return { success: true, domain: safeDomain };
}

// ════════════════════════════════════════════════════════════
// DEPLOY — BARE
// ════════════════════════════════════════════════════════════

async function deployBare({ name, domain, category, port, portmanPassword }, onLog) {
  const log = (msg) => onLog(msg);
  const safeDomain = sanitizeDomain(domain);
  const targetPort = parseInt(port);

  if (!name) throw new Error("Bare deploy requires name.");
  if (!category) throw new Error("Bare deploy requires category.");
  if (!Number.isInteger(targetPort) || targetPort <= 0) {
    throw new Error("Bare deploy requires a valid --port.");
  }

  log(`[deploy:bare] Starting deploy for '${name}' on port ${targetPort} -> ${safeDomain}`);

  const registry = reg.loadRegistry(portmanPassword);
  const ports = await scanner.scanPorts(registry);
  const activePort = ports.find((p) => p.port === targetPort && !p.isSystem);
  if (!activePort) {
    throw new Error(`Bare app '${name}' is not running on expected port ${targetPort}. Start it first, then retry.`);
  }
  log(`[deploy:bare] ✓ Active process detected on port ${targetPort}${activePort.pid ? ` (PID ${activePort.pid})` : ""}.`);

  await validateDNSForDeploy({ safeDomain, portmanPassword, log });

  await writeNginxConfig(safeDomain, nginxProxyConfig(safeDomain, targetPort), log);
  await runSSL({ domain: safeDomain, portmanPassword, log });
  await healthCheck(safeDomain, log);

  const reg2 = reg.loadRegistry(portmanPassword);
  reg.upsertApp(reg2, {
    name,
    port:     targetPort,
    category,
    runtime:  "bare",
    language: activePort.language || "unknown",
    pid:      activePort.pid || null,
    domain:   safeDomain,
    status:   "active",
  });
  reg.saveRegistry(reg2, portmanPassword);

  reg.audit("DEPLOY_BARE", { name, domain: safeDomain, port: targetPort });
  log(`[deploy:bare] ✓ Deploy complete! -> https://${safeDomain}`);

  return { success: true, port: targetPort, domain: safeDomain };
}

// ── Undeploy — remove Nginx config + optionally DNS record ──────
async function undeploy({ name, domain, removeDNS, portmanPassword }, onLog) {
  const log = (msg) => onLog && onLog(msg);
  const results = { nginx: false, dns: false, errors: [] };

  // Remove Nginx config
  if (domain) {
    const safeDomain = sanitizeDomain(domain);
    try {
      await scanner.sudoExec(`rm -f /etc/nginx/sites-enabled/${safeDomain}`);
      await scanner.sudoExec(`rm -f /etc/nginx/sites-available/${safeDomain}`);
      await scanner.sudoExec("systemctl reload nginx");
      log(`[undeploy] ✓ Nginx config removed for ${safeDomain}`);
      results.nginx = true;
    } catch (e) {
      log(`[undeploy][warn] Nginx removal: ${e.message}`);
      results.errors.push(e.message);
    }

    // Remove DNS record if requested
    if (removeDNS) {
      try {
        const cfToken = cf.getCFToken(portmanPassword);
        if (!cfToken) {
          log(`[undeploy][warn] No Cloudflare token — cannot remove DNS record automatically.`);
        } else {
          const result = await cf.removeDNSRecord({ domain: safeDomain, token: cfToken });
          log(`[undeploy] ✓ ${result.message}`);
          results.dns = true;
          reg.audit("DNS_REMOVED", { domain: safeDomain });
        }
      } catch (e) {
        log(`[undeploy][error] DNS removal failed: ${e.message}`);
        results.errors.push(e.message);
      }
    }
  }

  return results;
}

module.exports = { deployPM2, deployDocker, deployStatic, deployBare, findEnvFile, runSSL, undeploy };
