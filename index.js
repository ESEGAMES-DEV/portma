#!/usr/bin/env node
// ================================================================
// PORTMAN CLI — v2.0.0
// Commands: setup, start, run, next, scan, remove, passwd, tunnel, stop
// ================================================================

const { program } = require("commander");
const chalk       = require("chalk");
const readline    = require("readline");
const crypto      = require("crypto");
const http        = require("http");
const { exec, spawn } = require("child_process");
const fs          = require("fs");
const path        = require("path");
const os          = require("os");
const cfg         = require("./config");
const reg         = require("./engine/registry");
const authEng     = require("./engine/auth");
const qrcode      = require("qrcode-terminal");

// 127.0.0.1 explicitly — "localhost" can resolve to IPv6 ::1 while the
// server binds IPv4-only, making the health check fail against a live server.
const SERVER_URL = `http://127.0.0.1:${cfg.PORTMAN_SERVER_PORT}`;

// ── Prompt helper ───────────────────────────────────────────
// hidden=true: raw mode, shows * per char, no readline echo.
function prompt(question, hidden = false) {
  return new Promise((resolve) => {
    if (hidden) {
      process.stdout.write(question);
      let input = "";
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.setEncoding("utf8");
      const handler = (char) => {
        if (char === "\r" || char === "\n") {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.removeListener("data", handler);
          process.stdout.write("\n");
          resolve(input);
        } else if (char === "") {
          process.stdout.write("\n");
          process.exit();
        } else if (char === "" || char === "\b") {
          if (input.length > 0) {
            input = input.slice(0, -1);
            process.stdout.write("\b \b");
          }
        } else {
          input += char;
          process.stdout.write("*");
        }
      };
      process.stdin.on("data", handler);
    } else {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question(question, (answer) => {
        rl.close();
        resolve(answer.trim());
      });
    }
  });
}
// ── Check if server is running ────────────────────────────────
function isServerRunning() {
  return new Promise((resolve) => {
    http.get(`${SERVER_URL}/api/auth/status`, (r) => resolve(r.statusCode === 200))
        .on("error", () => resolve(false));
  });
}

// ── Start server in background ────────────────────────────────
async function ensureServer() {
  if (await isServerRunning()) return;

  const config   = reg.loadConfig();
  const registry = tryLoadRegistryForWatcherToken();

  const child = spawn(process.execPath, [path.join(__dirname, "server.js")], {
    detached: true,
    stdio:    "ignore",
    env: {
      ...process.env,
      PORTMAN_WATCHER_TOKEN: registry?.watcherToken || "",
      PORTMAN_BIND_HOST: "127.0.0.1",
    },
  });
  child.unref();

  process.stdout.write(chalk.dim("  Starting server"));
  for (let i = 0; i < 30; i++) {
    await sleep(300);
    if (await isServerRunning()) { process.stdout.write("\n"); return; }
    process.stdout.write(".");
  }
  process.stdout.write("\n");
  console.error(chalk.red("  Server failed to start."));
  process.exit(1);
}

function tryLoadRegistryForWatcherToken() {
  // Fix 4: derive watcher token from registry file — no plaintext hint in config
  const derived = reg.loadWatcherTokenFromRegistry();
  if (derived) return { watcherToken: derived };
  // Fallback for legacy installations that still have _watcherTokenHint
  const config = reg.loadConfig();
  return config._watcherTokenHint ? { watcherToken: config._watcherTokenHint } : null;
}

// ── Simple API call ───────────────────────────────────────────
function rawApiCall(method, path, body, token) {
  return new Promise((resolve, reject) => {
    const data    = body ? JSON.stringify(body) : null;
    const options = {
      hostname: "127.0.0.1",
      port:     cfg.PORTMAN_SERVER_PORT,
      path,
      method,
      headers:  {
        "Content-Type": "application/json",
        ...(token ? { "x-portman-token": token } : {}),
      },
    };
    const req = http.request(options, (res) => {
      let buf = "";
      res.on("data", (c) => (buf += c));
      res.on("end", () => {
        try {
          const parsed = JSON.parse(buf);
          if (res.statusCode >= 400) reject(new Error(parsed.error || "Request failed"));
          else resolve(parsed);
        } catch { reject(new Error("Invalid server response")); }
      });
    });
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

// Thin wrapper around rawApiCall. Privileges come from systemd capabilities
// and passwordless sudoers, so there is no interactive-auth retry here.
async function apiCall(method, path, body, token) {
  return rawApiCall(method, path, body, token);
}

// ── systemd service installer ─────────────────────────────────
// Installs portman as a managed service so it starts on boot and
// restarts on crash. The service inherits OS capabilities for
// sudo-less scanning and lockdown.
async function installSystemdService() {
  const os   = require("os");
  const path = require("path");
  const fs   = require("fs");
  const { execSync } = require("child_process");

  const user       = os.userInfo().username;
  const nodebin    = process.execPath;
  const serverPath = path.join(__dirname, "server.js");
  const workDir    = __dirname;

  const unit = `[Unit]
Description=Portma VPS Port Manager
After=network-online.target
Wants=network-online.target
# Never give up restarting. By default systemd stops trying after 5 restarts in
# 10s ("start-limit hit"), which can leave portma dead after a boot-time hiccup.
StartLimitIntervalSec=0

[Service]
Type=simple
User=${user}
WorkingDirectory=${workDir}
ExecStart=${nodebin} ${serverPath}
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
Environment=NODE_ENV=production
Environment=PORTMAN_BIND_HOST=127.0.0.1

[Install]
WantedBy=multi-user.target
`;

  const unitPath = "/etc/systemd/system/portma.service";
  const tmpPath  = `/tmp/portma_${Date.now()}.service`;

  fs.writeFileSync(tmpPath, unit);

  try {
    execSync(`sudo cp "${tmpPath}" "${unitPath}"`, { stdio: "pipe" });
    execSync("sudo systemctl daemon-reload", { stdio: "pipe" });
    execSync("sudo systemctl enable portma", { stdio: "pipe" });
    execSync("sudo systemctl restart portma", { stdio: "pipe" });
    fs.unlinkSync(tmpPath);
  } catch(e) {
    fs.unlinkSync(tmpPath);
    throw new Error(`systemd setup failed: ${e.message}\nManual fix:\n  sudo cp /tmp/portma.service /etc/systemd/system/\n  sudo systemctl daemon-reload && sudo systemctl enable portma && sudo systemctl start portma`);
  }
}

function waitForLocalMetricsAgent(timeoutMs = 6000) {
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

      req.setTimeout(750, () => req.destroy(new Error("metrics agent readiness check timed out")));
      req.on("error", (e) => retry(e.message));
    };

    const retry = (lastError) => {
      if (Date.now() >= deadline) {
        reject(new Error(lastError || "metrics agent did not become ready"));
        return;
      }
      setTimeout(poll, 200);
    };

    poll();
  });
}

// ── Session expiry check — call inside every catch block ──────
function handleSessionError(e) {
  if (e && e.message && e.message.includes("No active session")) {
    console.log(chalk.red("  Session expired. Run 'portman start' to re-authenticate."));
    process.exit(1);
  }
}

// ── Load saved session token ──────────────────────────────────
const SESSION_FILE = path.join(os.homedir(), ".portman", ".session");

function loadToken() {
  try { return require("fs").readFileSync(SESSION_FILE, "utf8").trim(); } catch { return null; }
}

function saveToken(token) {
  require("fs").writeFileSync(SESSION_FILE, token, { mode: 0o600 });
}

function clearToken() {
  try { require("fs").unlinkSync(SESSION_FILE); } catch {}
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

// ── Restart helper — stop, wait for port release, start, login ─
async function restartServer() {
  // Under systemd, systemctl is the ONLY real restart. The old pkill targeted
  // "portman2/server.js" (a path that never matches) and was a silent no-op —
  // which is why config changes never took effect. Try systemd first.
  if (restartServiceIfManaged()) {
    await sleep(1500);
    await cliLogin();
    return;
  }
  console.log(chalk.dim("  Stopping server…"));
  await new Promise((resolve) => {
    exec(`pkill -f "${path.join(__dirname, "server.js")}"`, () => {
      clearToken();
      setTimeout(resolve, 1200); // brief pause for port to release
    });
  });
  console.log(chalk.dim("  Starting server…"));
  await ensureServer();
  console.log(chalk.green("  Server restarted."));
  await cliLogin();
}

// Ask "Restart now?" and restart on yes
async function offerRestart() {
  const ans = await prompt(chalk.cyan("  Restart Portman now to apply this change? (y/n): "));
  if (ans.trim().toLowerCase() === "y") await restartServer();
}

// ── Dependency checks ──────────────────────────────────────────
function execShell(command, opts = {}) {
  return new Promise((resolve) => {
    exec(command, { maxBuffer: 1024 * 1024 * 5, ...opts }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: stdout || "", stderr: stderr || "", error: err });
    });
  });
}

async function commandExists(command) {
  const result = await execShell(`which ${command}`);
  return result.ok && !!result.stdout.trim();
}

async function runInstallCommand(label, command) {
  console.log(chalk.dim(`  Running: ${command}`));
  const result = await execShell(command);
  if (result.ok) {
    console.log(chalk.green(`  ✓ ${label} installed.`));
    return true;
  }
  const msg = (result.stderr || result.stdout || result.error?.message || "install failed").trim();
  console.log(chalk.yellow(`  ⚠ Could not install ${label}: ${msg}`));
  return false;
}

async function offerInstall(label, command, promptText) {
  const answer = await prompt(`  ${promptText} Install now? (yes/no): `);
  if (answer.toLowerCase() !== "yes") {
    console.log(chalk.dim(`  Skipped. Manual install: ${command}`));
    return false;
  }
  return runInstallCommand(label, command);
}

async function ensureSetupDependency(dep) {
  if (dep.exists) return true;
  if (!dep.installCommand) {
    console.log(chalk.yellow(`  ${dep.missingMessage}`));
    return false;
  }
  return offerInstall(dep.label, dep.installCommand, dep.missingMessage);
}

async function buildMetricsAgentIfNeeded(goInstalled) {
  // A prebuilt arch-specific binary ships in the npm package — if present,
  // there is nothing to build (the common case on a normal install).
  if (resolveMetricsBinary()) return true;

  if (!goInstalled) {
    console.log(chalk.yellow("  [metrics] Go not installed — metrics-agent disabled. Install: sudo apt install -y golang-go"));
    return false;
  }

  const outName = process.platform === "win32"
    ? "portma-metrics.exe"
    : `portma-metrics-${process.platform}-${process.arch}`;
  console.log(chalk.dim("  [metrics] metrics-agent binary missing. Building with Go..."));
  const result = await execShell(`go build -trimpath -ldflags="-s -w" -o ${outName} .`, {
    cwd: path.join(__dirname, "metrics-agent"),
  });
  if (result.ok) {
    console.log(chalk.green("  [metrics] metrics-agent built successfully."));
    return true;
  }
  const msg = (result.stderr || result.stdout || result.error?.message || "go build failed").trim();
  console.log(chalk.yellow(`  [metrics] metrics-agent build failed: ${msg}`));
  return false;
}

// Resolve the prebuilt metrics-agent binary for THIS os+arch (mirrors the
// resolution in server.js). The npm package ships portma-metrics-linux-x64 and
// -linux-arm64, so a normal install never needs Go or a symlink.
function resolveMetricsBinary() {
  const dir = path.join(__dirname, "metrics-agent");
  const candidates = process.platform === "win32"
    ? ["portma-metrics.exe", "portma-metrics-win32-x64"]
    : [`portma-metrics-${process.platform}-${process.arch}`, "portma-metrics"];
  for (const name of candidates) {
    const p = path.join(dir, name);
    if (isUsableMetricsBinary(p)) return p;
  }
  return null;
}

function isUsableMetricsBinary(filePath) {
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

async function checkDependencies(commandName = "") {
  const isSetup = commandName === "setup";
  const major = parseInt(process.version.replace(/^v/, "").split(".")[0], 10);

  if (Number.isFinite(major) && major < 16) {
    console.error(chalk.red(`  Node.js ${process.version} is not supported. Install Node.js v16 or newer.`));
    process.exit(1);
  }
  if (Number.isFinite(major) && major < 18) {
    console.log(chalk.yellow(`  Warning: Node.js ${process.version} detected. Node.js v18+ is recommended.`));
  }

  const deps = {
    pm2: {
      label: "PM2",
      exists: await commandExists("pm2"),
      installCommand: "npm install -g pm2",
      missingMessage: "PM2 missing. Install with: npm install -g pm2.",
    },
    nginx: {
      label: "Nginx",
      exists: await commandExists("nginx"),
      installCommand: "sudo apt install -y nginx",
      missingMessage: "Nginx missing. Install with: sudo apt install -y nginx.",
    },
    certbot: {
      label: "Certbot",
      exists: await commandExists("certbot"),
      installCommand: "sudo apt install -y certbot python3-certbot-nginx",
      missingMessage: "Certbot missing. Install with: sudo apt install -y certbot python3-certbot-nginx.",
    },
  };

  if (isSetup) {
    await ensureSetupDependency(deps.pm2);
    await ensureSetupDependency(deps.nginx);
    await ensureSetupDependency(deps.certbot);
  } else {
    if (!deps.pm2.exists) {
      await offerInstall(deps.pm2.label, deps.pm2.installCommand, deps.pm2.missingMessage);
    }
    if (!deps.nginx.exists) console.log(chalk.yellow(`  ${deps.nginx.missingMessage}`));
    if (!deps.certbot.exists) console.log(chalk.yellow(`  ${deps.certbot.missingMessage}`));
  }

  const goInstalled = await commandExists("go");
  if (!goInstalled) {
    console.log(chalk.yellow("  [metrics] Go not installed — metrics-agent disabled. Install: sudo apt install -y golang-go"));
  }
  await buildMetricsAgentIfNeeded(goInstalled);

  return { ...deps, goInstalled };
}

async function offerNginxCertbotInstallIfMissing() {
  const nginxExists = await commandExists("nginx");
  if (!nginxExists) {
    await offerInstall(
      "Nginx",
      "sudo apt install -y nginx",
      "Nginx missing. Install with: sudo apt install -y nginx."
    );
  }

  const certbotExists = await commandExists("certbot");
  if (!certbotExists) {
    await offerInstall(
      "Certbot",
      "sudo apt install -y certbot python3-certbot-nginx",
      "Certbot missing. Install with: sudo apt install -y certbot python3-certbot-nginx."
    );
  }
}

program.hook("preAction", async (_thisCommand, actionCommand) => {
  await checkDependencies(actionCommand.name());
});

// ════════════════════════════════════════════════════════════
// SETUP COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("setup")
  .description("First-time setup: create password, TOTP, recovery code")
  .action(async () => {
    console.log(chalk.green("\n  ╔══════════════════════════════════╗"));
    console.log(chalk.green(`  ║   PORTMAN SETUP — v${cfg.PORTMAN_VERSION}         ║`));
    console.log(chalk.green("  ╚══════════════════════════════════╝\n"));

    reg.ensurePortmanDir();

    // Check if already set up
    const { REGISTRY_PATH } = reg;
    if (require("fs").existsSync(REGISTRY_PATH)) {
      const overwrite = await prompt("  Registry already exists. Overwrite? (yes/no): ");
      if (overwrite.toLowerCase() !== "yes") {
        console.log(chalk.yellow("  Setup cancelled."));
        process.exit(0);
      }
    }

    // 1. Choose portman password
    console.log(chalk.dim("  Step 1/5: Choose your Portman password"));
    console.log(chalk.dim("  (This is separate from your VPS sudo password)\n"));
    let pw, pw2;
    do {
      pw  = await prompt("  Password: ", true);
      pw2 = await prompt("  Confirm:  ", true);
      if (pw !== pw2) console.log(chalk.red("  Passwords don't match. Try again.\n"));
    } while (pw !== pw2);
    if (pw.length < 12) {
      console.log(chalk.yellow("  Warning: password is short. Minimum 12 characters recommended."));
    }

    // 2. Ntfy server URL — topics are auto-generated (never hand-typed)
    console.log(chalk.dim("\n  Step 2/5: Ntfy push notifications"));
    console.log(chalk.dim("  Portma generates secret topics for you. Just point it at your ntfy server."));
    const ntfyUrl = (await prompt("  Ntfy server URL (blank = https://ntfy.sh): ")).trim() || "https://ntfy.sh";

    // 3. VPS config
    console.log(chalk.dim("\n  Step 3/5: VPS configuration"));
    const vpsUser = await prompt(`  VPS username (default: ${os.userInfo().username}): `) || os.userInfo().username;
    const vpsHost = await prompt("  VPS IP or hostname: ");

    // SSL email is optional; Certbot can register without email if left blank.
    console.log(chalk.dim("\n  SSL certificate email (optional; used by Let's Encrypt)"));
    let sslEmail = "";
    while (true) {
      sslEmail = await prompt("  Email address (leave blank to skip): ");
      if (!sslEmail || (sslEmail.includes("@") && sslEmail.includes("."))) {
        break;
      }
      console.log(chalk.red("  Enter a valid email address, or leave it blank.\n"));
    }

    // 4. Generate TOTP
    console.log(chalk.dim("\n  Step 4/5: Two-factor authentication (TOTP)\n"));
    const totpSecret   = authEng.generateTOTPSecret();
    const { qr, otpauth } = await authEng.generateTOTPQR(totpSecret, vpsUser);

    console.log("  Scan this QR code with Google Authenticator:\n");
    console.log(qr);
    console.log(chalk.dim(`  Manual entry: ${otpauth}\n`));
    await prompt("  Press Enter once you've scanned the QR code...");

    // Verify TOTP
    let totpOk = false;
    for (let i = 0; i < 3; i++) {
      const code = await prompt("  Enter the 6-digit code to verify: ");
      if (authEng.verifyTOTP(code, totpSecret)) { totpOk = true; break; }
      console.log(chalk.red("  Incorrect code. Try again."));
    }
    if (!totpOk) {
      console.log(chalk.red("  TOTP verification failed 3 times. Setup aborted."));
      process.exit(1);
    }
    console.log(chalk.green("  ✓ TOTP verified!"));

    // 5. Recovery code
    console.log(chalk.dim("\n  Step 5/5: Recovery code\n"));
    const recoveryCode = authEng.generateRecoveryCode();
    console.log(chalk.yellow("  ┌─────────────────────────────────────────┐"));
    console.log(chalk.yellow(`  │  Recovery Code: ${chalk.bold(recoveryCode)}  │`));
    console.log(chalk.yellow("  └─────────────────────────────────────────┘"));
    console.log(chalk.red("  Store this in a password manager. It cannot be recovered.\n"));
    await prompt("  Press Enter to confirm you've saved the recovery code...");

    // 6. Build registry — ntfy material (token, topics, E2E, HMAC) is
    //    auto-generated; the registry is the single source of truth.
    const registry = reg.emptyRegistry();
    registry.totpSecret      = totpSecret;
    registry.recoveryCodeHash = authEng.hashRecoveryCode(recoveryCode);
    const { hash } = authEng.hashPortmanPassword(pw);
    registry.passwordHash    = hash;
    reg.ensureNtfyConfig(registry); // generates watcherToken + both topics + E2E + HMAC

    reg.saveRegistry(registry, pw);
    console.log(chalk.green("\n  ✓ Registry created and encrypted."));

    // 7. Save plain config (NO topics here — they live encrypted in watcher.key)
    reg.saveConfig({
      vpsUser,
      vpsHost,
      sslEmail,
      ntfyBaseUrl:     ntfyUrl,
      portmanPort:     cfg.PORTMAN_SERVER_PORT,
    });

    // 8. THE single atomic write — mirrors topics + E2E + HMAC into watcher.key
    //    and syncs _watcherTokenHint, all from registry.watcherToken. No drift.
    reg.persistWatcherKey(registry);
    console.log(chalk.green("  ✓ Ntfy topics auto-generated and secured."));
    console.log(chalk.green("  ✓ Config saved."));

    // Fix nginx permissions for home directory
    const { exec } = require("child_process");
    exec(`sudo chmod o+x ${os.homedir()}`, () => {});
    await offerNginxCertbotInstallIfMissing();

    // Configure certbot sudoers rule for passwordless SSL deploy (Change 1)
    exec(
      `echo '${os.userInfo().username} ALL=(ALL) NOPASSWD: /usr/bin/certbot' | sudo tee /etc/sudoers.d/portman-certbot > /dev/null 2>&1 && sudo chmod 440 /etc/sudoers.d/portman-certbot 2>&1`,
      (err) => {
        if (!err) console.log(chalk.green("  ✓ Certbot sudoers rule configured (passwordless SSL)."));
        else      console.log(chalk.yellow("  ⚠ Could not configure certbot sudoers rule — SSL deploy may prompt for password."));
      }
    );

    // Grant read access to the system auth log so the watcher can alert on
    // failed logins to ANY VPS user (not just portman). adm = /var/log/auth.log,
    // systemd-journal = journald fallback. Takes effect after the next login or
    // service restart.
    exec(
      `sudo usermod -aG adm,systemd-journal ${os.userInfo().username} 2>&1`,
      (err) => {
        if (!err) console.log(chalk.green("  ✓ Added to 'adm'/'systemd-journal' groups (system-wide login alerts)."));
        else      console.log(chalk.yellow("  ⚠ Could not add auth-log groups — system-wide login alerts may be disabled."));
      }
    );

    reg.audit("SETUP_COMPLETE", { vpsUser });

    // Step: systemd service setup
    console.log(chalk.bold.cyan("\n  Final Step — System Service\n"));
    console.log("  Install portma as a system service so it starts automatically on boot?");
    const installService = await prompt("  Install systemd service? (yes/no): ");

    if (installService.toLowerCase() === "yes") {
      try {
        await installSystemdService();
        console.log(chalk.green("  ✓ Portma will now start automatically on boot."));
        console.log(chalk.green("  ✓ Portma will restart automatically if it crashes."));
        console.log(chalk.dim("  Manage with: sudo systemctl start|stop|restart|status portma"));
      } catch(e) {
        console.log(chalk.yellow(`  ⚠ ${e.message}`));
        console.log(chalk.dim("  Run 'portma install-service' later to retry."));
      }
    } else {
      console.log(chalk.dim("  Skipped. Run 'portma install-service' later to set this up."));
    }

    console.log(chalk.green("\n  Setup complete!\n"));
    console.log(chalk.cyan("  Next steps:"));
    console.log(chalk.cyan("    1. portma guard-pairing   — print the QR, scan it in the phone app"));
    console.log(chalk.cyan("    2. portma start           — launch the dashboard\n"));
  });

// ════════════════════════════════════════════════════════════
// START COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("start")
  .description("Start server and open dashboard")
  .action(async () => {
    console.log(chalk.green("\n  PORTMAN — starting...\n"));
    await ensureServer();

    // CLI login flow
    const token = await cliLogin();
    if (!token) { console.log(chalk.red("  Authentication failed.")); process.exit(1); }
    await ensureMetricsAgent(token);

    console.log(chalk.cyan(`\n  Dashboard → ${SERVER_URL}`));
    console.log(chalk.dim("  Opening in browser...\n"));
    const open = require("open");
    await open(SERVER_URL);
  });

// ════════════════════════════════════════════════════════════
// CLI LOGIN HELPER
// ════════════════════════════════════════════════════════════

async function cliLogin() {
  const pw   = await prompt("  Portman password: ", true);
  const totp = await prompt("  Authenticator code: ");

  try {
    const result = await apiCall("POST", "/api/auth", { password: pw, totp });
    saveToken(result.token);
    console.log(chalk.green("  ✓ Authenticated."));
    return result.token;
  } catch (e) {
    console.log(chalk.red(`  Auth failed: ${e.message}`));
    return null;
  }
}

async function ensureMetricsAgent(token) {
  try {
    const result = await apiCall("POST", "/api/metrics/start", {}, token);
    console.log(chalk.green(`  ✓ Metrics agent ready on 127.0.0.1:9732 (PID ${result.pid}).`));
  } catch (e) {
    console.log(chalk.yellow(`  [metrics] Not ready: ${e.message}`));
    console.log(chalk.dim("  Run 'portman metrics-start' for manual diagnostics, or check server logs for the build/start error."));
  }
}

// ════════════════════════════════════════════════════════════
// RUN COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("run")
  .description("Launch an app with automatic port assignment")
  .requiredOption("--name <name>",     "App name (must match PM2 name)")
  .requiredOption("--cat <category>",  "Category: frontend|backend|internal|websocket|experimental|microservices|admin")
  .option("--runtime <runtime>",       "Runtime: pm2 (default)|docker|compose", "pm2")
  .option("--entry <file>",            "Entry file: server.js, main.py, etc.")
  .option("--npm [script]",            "Use npm run <script> (default: start)")
  .option("--image <image>",           "Docker image name")
  .option("--internal-port <port>",    "Container internal port (Docker only)")
  .option("--compose <path>",          "Path to docker-compose.yml")
  .option("--dir <path>",              "Working directory (default: cwd)")
  .option("--lang <language>",         "Force language: node|python|php|ruby|go")
  .option("--internal",                "Mark as internal service (no domain, only accessible via internal proxy)")
  .action(async (opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated. Run 'portman start' first.")); process.exit(1); }

    console.log(chalk.cyan(`\n  Launching '${opts.name}'...\n`));

    const payload = {
      name:          opts.name,
      category:      opts.cat,
      runtime:       opts.runtime,
      entryFile:     opts.entry || null,
      useNpm:        opts.npm !== undefined,
      npmScript:     typeof opts.npm === "string" ? opts.npm : "start",
      workingDir:    opts.dir || process.cwd(),
      image:         opts.image || null,
      internalPort:  opts.internalPort ? parseInt(opts.internalPort) : null,
      composePath:   opts.compose || null,
      language:      opts.lang || null,
      internal:      opts.internal || false,
    };

    try {
      const result = await apiCall("POST", "/api/apps/run", payload, token);
      for (const line of result.log) {
        const color = line.startsWith("[ok]") ? chalk.green
                    : line.startsWith("[error]") || line.startsWith("[blocked]") ? chalk.red
                    : line.startsWith("[warn]") ? chalk.yellow
                    : chalk.dim;
        console.log("  " + color(line));
      }
      if (result.success) {
        console.log(chalk.green(`\n  ✓ '${opts.name}' running on port ${result.port}\n`));
      }
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// NEXT COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("next <category>")
  .description("Get next available port for a category")
  .action(async (category) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const { port, range } = await apiCall("GET", `/api/ports/next?category=${category}`, null, token);
      console.log();
      console.log(chalk.dim("  Category : ") + chalk.white(category));
      console.log(chalk.dim("  Range    : ") + chalk.white(`${range.start}–${range.end}`));
      console.log(chalk.dim("  Port     : ") + chalk.green.bold(port));
      console.log();
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// SCAN COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("scan")
  .description("Print all active ports to terminal")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const { ports } = await apiCall("GET", "/api/ports", null, token);
      const col = (s, w) => String(s || "—").slice(0, w).padEnd(w);
      console.log();
      console.log(chalk.bold("  PORTMAN — Active Ports\n"));
      console.log(chalk.dim("  " + col("PORT",7) + col("APP",22) + col("RUNTIME",10) + col("CATEGORY",14) + "STATUS"));
      console.log(chalk.dim("  " + "─".repeat(70)));
      for (const p of ports) {
        const status = p.isSystem ? chalk.dim("system")
          : p.status === "ok"           ? chalk.green("✓ ok")
          : p.status === "wrong_range"  ? chalk.yellow("⚠ wrong range")
          : chalk.red("? unregistered");
        console.log("  " + chalk.bold(col(p.port,7)) + col(p.appName||p.procName,22) + col(p.runtime,10) + col(p.category,14) + status);
      }
      console.log();
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// REMOVE COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("remove <name>")
  .description("Unregister an app from the registry")
  .option("--hard",        "Permanently delete (default: mark inactive)")
  .option("--stop",        "Also stop and delete from PM2")
  .option("--dns",         "Also remove DNS record from Cloudflare")
  .option("--domain <d>",  "Domain to remove from Nginx + Cloudflare")
  .action(async (name, opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }

    const confirmMsg = opts.stop
      ? `  Remove '${name}' from registry AND stop PM2 process? (yes/no): `
      : `  Remove '${name}' from registry? (yes/no): `;

    const confirm = await prompt(confirmMsg);
    if (confirm.toLowerCase() !== "yes") { console.log("  Cancelled."); return; }

    try {
      // 1. Stop PM2 if requested
      if (opts.stop) {
        try {
          await apiCall("POST", `/api/apps/${name}/pm2-stop`, {}, token);
          console.log(chalk.green(`  ✓ PM2 process '${name}' stopped and deleted.`));
        } catch (e) {
          console.log(chalk.yellow(`  ⚠ PM2 stop: ${e.message}`));
        }
      }

      // 2. Remove from Nginx + optionally DNS
      if (opts.domain) {
        let removeDNS = false;
        if (opts.dns) {
          const dnsCon = await prompt(`  Remove DNS record for ${opts.domain} from Cloudflare? (yes/no): `);
          removeDNS = dnsCon.toLowerCase() === "yes";
        }
        // Stream undeploy logs
        const http    = require("http");
        const options = {
          hostname: "127.0.0.1",
          port:     cfg.PORTMAN_SERVER_PORT,
          path:     "/api/undeploy",
          method:   "POST",
          headers:  { "Content-Type": "application/json", "x-portman-token": token },
        };
        await new Promise((resolve) => {
          const req = http.request(options, (res) => {
            let buf = "";
            res.on("data", (c) => {
              buf += c;
              const lines = buf.split("\n\n");
              buf = lines.pop();
              for (const line of lines) {
                if (!line.startsWith("data:")) continue;
                try {
                  const ev = JSON.parse(line.slice(5).trim());
                  if (ev.type === "log") console.log("  " + chalk.dim(ev.msg));
                } catch {}
              }
            });
            res.on("end", resolve);
          });
          req.on("error", resolve);
          req.write(JSON.stringify({ name, domain: opts.domain, removeDNS }));
          req.end();
        });
      }

      // 3. Remove from portman registry
      const qs     = opts.hard ? "?hard=true" : "";
      const result = await apiCall("DELETE", `/api/apps/${name}${qs}`, null, token);
      console.log(chalk.green(`  ✓ '${name}' marked as ${result.status}.`));
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// PASSWD COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("passwd")
  .description("Change your Portman password (re-encrypts registry)")
  .action(async () => {
    console.log(chalk.cyan("\n  Change Portman Password\n"));

    const oldPw  = await prompt("  Current password: ", true);
    const totp   = await prompt("  Authenticator code: ");

    // Verify via full auth
    const result = await authEng.authenticate(oldPw, totp);
    if (!result.ok) {
      console.log(chalk.red(`  Authentication failed: ${result.error}`));
      process.exit(1);
    }

    let newPw, newPw2;
    do {
      newPw  = await prompt("  New password: ", true);
      newPw2 = await prompt("  Confirm new password: ", true);
      if (newPw !== newPw2) console.log(chalk.red("  Passwords don't match.\n"));
    } while (newPw !== newPw2);

    try {
      // Decrypt with old password, re-encrypt with new
      const registry = reg.loadRegistry(oldPw);
      const { hash } = authEng.hashPortmanPassword(newPw);
      registry.passwordHash = hash;
      reg.saveRegistry(registry, newPw);
      reg.audit("PASSWORD_CHANGED");
      console.log(chalk.green("\n  ✓ Password changed successfully.\n"));
      console.log(chalk.dim("  Your TOTP app does not need to be updated.\n"));
    } catch (e) {
      console.error(chalk.red(`  Failed: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// TUNNEL COMMAND (run on LOCAL machine)
// ════════════════════════════════════════════════════════════

program
  .command("tunnel")
  .description("Open SSH tunnel to VPS dashboard (run on your LOCAL machine)")
  .option("--host <host>", "VPS hostname or IP (reads from config if not provided)")
  .option("--user <user>", "VPS username")
  .action(async (opts) => {
    const config = reg.loadConfig();
    const host   = opts.host || config.vpsHost;
    const user   = opts.user || config.vpsUser || os.userInfo().username;

    if (!host) {
      console.log(chalk.red("  No VPS host found. Pass --host YOUR_VPS_IP"));
      process.exit(1);
    }

    const localPort  = cfg.PORTMAN_SERVER_PORT;
    const remotePort = cfg.PORTMAN_SERVER_PORT;

    console.log(chalk.cyan(`\n  Opening SSH tunnel: localhost:${localPort} → ${host}:${remotePort}\n`));
    console.log(chalk.dim("  Press Ctrl+C to close the tunnel.\n"));

    const tunnel = spawn("ssh", [
      "-N", "-L", `${localPort}:127.0.0.1:${remotePort}`,
      `${user}@${host}`,
    ], { stdio: "inherit" });

    // Open browser after brief delay
    setTimeout(async () => {
      const open = require("open");
      await open(`http://localhost:${localPort}`);
      console.log(chalk.cyan(`  Dashboard → http://localhost:${localPort}`));
    }, 1500);

    tunnel.on("exit", (code) => {
      console.log(chalk.dim(`\n  Tunnel closed (exit ${code}).`));
    });
  });

// ════════════════════════════════════════════════════════════
// DEPLOY COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("deploy")
  .description("Deploy an app (PM2, Docker, static, or bare) with Nginx + SSL")
  .requiredOption("--type <type>",    "Deploy type: pm2 | docker | static | bare")
  .option("--dir <path>",             "App directory path (required except bare)")
  .requiredOption("--domain <domain>","Domain name (e.g. api.your-domain.com)")
  .option("--name <name>",            "App/PM2 process name (required for pm2)")
  .option("--cat <category>",         "Port category: backend|frontend|etc (required for pm2, docker, and bare)")
  .option("--port <port>",            "Existing active port (required for bare)")
  .action(async (opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated. Run 'portman start' first.")); process.exit(1); }

    // Validate
    const validTypes = new Set(["pm2", "docker", "static", "bare"]);
    if (!validTypes.has(opts.type)) {
      console.log(chalk.red("  Deploy type must be one of: pm2 | docker | static | bare"));
      process.exit(1);
    }
    if (opts.type !== "bare" && !opts.dir) {
      console.log(chalk.red("  Deploy requires --dir unless --type bare"));
      process.exit(1);
    }
    if (opts.type === "pm2" && (!opts.name || !opts.cat)) {
      console.log(chalk.red("  PM2 deploy requires --name and --cat"));
      process.exit(1);
    }
    if (opts.type === "docker" && !opts.cat) {
      console.log(chalk.red("  Docker deploy requires --cat"));
      process.exit(1);
    }
    if (opts.type === "bare" && (!opts.name || !opts.cat || !opts.port)) {
      console.log(chalk.red("  Bare deploy requires --name, --cat, and --port"));
      process.exit(1);
    }

    console.log(chalk.cyan(`\n  Deploying ${opts.type.toUpperCase()} app → ${opts.domain}\n`));

    const payload = {
      type:     opts.type,
      dir:      opts.dir,
      domain:   opts.domain,
      name:     opts.name || null,
      category: opts.cat || null,
      port:     opts.port ? parseInt(opts.port) : null,
    };

    // SSE stream from server
    const http   = require("http");
    const options = {
      hostname: "127.0.0.1",
      port:     cfg.PORTMAN_SERVER_PORT,
      path:     "/api/deploy",
      method:   "POST",
      headers:  {
        "Content-Type":    "application/json",
        "x-portman-token": token,
      },
    };

    await new Promise((resolve) => {
      const req = http.request(options, (res) => {
        if (res.statusCode === 401) {
          console.log(chalk.red("  Session expired. Run 'portman start' to re-authenticate."));
          process.exit(1);
        }
        let buf = "";
        res.on("data", (chunk) => {
          const raw = chunk.toString();
          if (raw.includes("No active session")) {
            console.log(chalk.red("  Session expired. Run 'portman start' to re-authenticate."));
            process.exit(1);
          }
          buf += raw;
          const lines = buf.split("\n\n");
          buf = lines.pop();
          for (const line of lines) {
            if (!line.startsWith("data:")) continue;
            try {
              const event = JSON.parse(line.slice(5).trim());
              if (event.type === "log") {
                const msg = event.msg;
                const color = msg.startsWith("[error]")   ? chalk.red
                            : msg.includes("✓")           ? chalk.green
                            : msg.includes("[warn]")      ? chalk.yellow
                            : msg.includes("[ssl]")       ? chalk.cyan
                            : msg.includes("[nginx]")     ? chalk.magenta
                            : msg.includes("[docker]")    ? chalk.blue
                            : chalk.dim;
                console.log("  " + color(msg));
              } else if (event.type === "done") {
                console.log(chalk.green(`\n  ✓ Deploy complete!\n`));
              } else if (event.type === "error") {
                console.log(chalk.red(`\n  ✗ Deploy failed: ${event.error}\n`));
              }
            } catch {}
          }
        });
        res.on("end", resolve);
      });
      req.on("error", (e) => { console.error(chalk.red(`  Connection error: ${e.message}`)); resolve(); });
      req.write(JSON.stringify(payload));
      req.end();
    });
  });

// ════════════════════════════════════════════════════════════
// DB COMMAND
// ════════════════════════════════════════════════════════════

const dbCmd = program
  .command("db")
  .description("Database management (PostgreSQL, MySQL, Redis)");

// portman db create --type postgres --db-name mydb --db-user myuser --db-password secret
// portman db create --type redis --app-name myapp
dbCmd
  .command("create")
  .description("Provision a new database or Redis slot")
  .requiredOption("--type <type>",        "DB type: postgres | mysql | redis")
  .option("--db-name <name>",             "Database name (postgres/mysql)")
  .option("--db-user <user>",             "Database username (postgres/mysql)")
  .option("--db-password <password>",     "Database password (postgres/mysql) — will prompt if omitted")
  .option("--app-name <name>",            "App name for Redis slot assignment")
  .action(async (opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }

    let password = opts.dbPassword;

    if ((opts.type === "postgres" || opts.type === "mysql") && !password) {
      password = await prompt("  Database password: ", true);
    }

    const payload = {
      type:       opts.type,
      dbName:     opts.dbName     || null,
      dbUser:     opts.dbUser     || null,
      dbPassword: password        || null,
      appName:    opts.appName    || null,
    };

    try {
      const result = await apiCall("POST", "/api/db/create", payload, token);
      console.log();
      for (const line of (result.log || [])) {
        const color = line.includes("✓") ? chalk.green : line.includes("[error]") ? chalk.red : chalk.dim;
        console.log("  " + color(line));
      }

      if (result.connections) {
        console.log();
        console.log(chalk.bold.cyan(`  ── ${result.connections.label} Connection Strings ──\n`));
        console.log(chalk.dim("  For PM2 apps (direct host access):"));
        console.log(chalk.green("  " + result.connections.pm2));
        console.log();
        console.log(chalk.dim("  For Docker apps (container network):"));
        console.log(chalk.green("  " + result.connections.docker));
        if (result.connections.note) {
          console.log();
          console.log(chalk.yellow("  ⚠ " + result.connections.note));
        }
        if (result.connections.dbIndex !== undefined) {
          console.log();
          console.log(chalk.dim("  Redis DB Index: ") + chalk.bold(result.connections.dbIndex));
        }
        console.log();
      }
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// portman db list
dbCmd
  .command("list")
  .description("List all database registrations")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const data = await apiCall("GET", "/api/db", null, token);
      console.log();

      if (data.postgres?.length) {
        console.log(chalk.bold.cyan("  PostgreSQL"));
        for (const d of data.postgres) {
          console.log(`  ${chalk.green(d.dbName)} / user: ${chalk.dim(d.dbUser)} — created ${new Date(d.createdAt).toLocaleDateString()}`);
        }
        console.log();
      }

      if (data.mysql?.length) {
        console.log(chalk.bold.cyan("  MySQL"));
        for (const d of data.mysql) {
          console.log(`  ${chalk.green(d.dbName)} / user: ${chalk.dim(d.dbUser)} — created ${new Date(d.createdAt).toLocaleDateString()}`);
        }
        console.log();
      }

      if (data.redis?.length) {
        console.log(chalk.bold.cyan("  Redis"));
        for (const d of data.redis) {
          const statusColor = d.status === "active" ? chalk.green : chalk.dim;
          console.log(`  DB ${chalk.bold(d.dbIndex)} → ${statusColor(d.appName)} (${d.status})`);
        }
        console.log();
      }

      if (!data.postgres?.length && !data.mysql?.length && !data.redis?.length) {
        console.log(chalk.dim("  No databases registered yet."));
      }
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// portman db remove --type postgres --name mydb --user myuser
dbCmd
  .command("remove")
  .description("Drop a database or free a Redis slot")
  .requiredOption("--type <type>",  "DB type: postgres | mysql | redis")
  .requiredOption("--name <name>",  "Database name (postgres/mysql) or app name (redis)")
  .option("--user <user>",          "Database user to also drop (postgres/mysql)")
  .action(async (opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }

    const confirmMsg = opts.type === "redis"
      ? `Free Redis slot for '${opts.name}'? This will FLUSH the database. (yes/no): `
      : `Drop database '${opts.name}'? This is IRREVERSIBLE. (yes/no): `;

    const confirm = await prompt(`  ${confirmMsg}`);
    if (confirm.toLowerCase() !== "yes") { console.log("  Cancelled."); return; }

    try {
      const qs     = opts.user ? `?user=${opts.user}` : "";
      const result = await apiCall("DELETE", `/api/db/${opts.type}/${opts.name}${qs}`, null, token);
      for (const line of (result.log || [])) {
        console.log("  " + (line.includes("✓") ? chalk.green(line) : chalk.dim(line)));
      }
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// SSL COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("ssl <domain>")
  .description("Install SSL certificate for an already-deployed domain")
  .action(async (domain) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }

    console.log(chalk.cyan(`\n  Installing SSL for ${domain}...\n`));

    const http    = require("http");
    const options = {
      hostname: "127.0.0.1",
      port:     cfg.PORTMAN_SERVER_PORT,
      path:     "/api/ssl",
      method:   "POST",
      headers:  { "Content-Type": "application/json", "x-portman-token": token },
    };

    await new Promise((resolve) => {
      const req = http.request(options, (res) => {
        if (res.statusCode === 401) {
          console.log(chalk.red("  Session expired. Run 'portman start' to re-authenticate."));
          process.exit(1);
        }
        let buf = "";
        res.on("data", (chunk) => {
          const raw = chunk.toString();
          if (raw.includes("No active session")) {
            console.log(chalk.red("  Session expired. Run 'portman start' to re-authenticate."));
            process.exit(1);
          }
          buf += raw;
          const lines = buf.split("\n\n");
          buf = lines.pop();
          for (const line of lines) {
            if (!line.startsWith("data:")) continue;
            try {
              const event = JSON.parse(line.slice(5).trim());
              if (event.type === "log") {
                const msg   = event.msg;
                const color = msg.includes("[error]") ? chalk.red
                            : msg.includes("✓")       ? chalk.green
                            : msg.includes("[warn]")  ? chalk.yellow
                            : chalk.dim;
                console.log("  " + color(msg));
              } else if (event.type === "done") {
                console.log(chalk.green("\n  ✓ SSL installed.\n"));
              }
            } catch {}
          }
        });
        res.on("end", resolve);
      });
      req.on("error", (e) => { console.error(chalk.red(e.message)); resolve(); });
      req.write(JSON.stringify({ domain }));
      req.end();
    });
  });

// ════════════════════════════════════════════════════════════
// CONFIG COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("config")
  .description("Set configuration values")
  .requiredOption("--key <key>",     "Config key: cloudflare-token | vps-ip | ssl-email | ntfy-url | ssh-login-alerts | db-docker-linking | pg-root-password | mysql-root-password")
  .option("--value <value>",         "Value to set (will prompt if omitted)")
  .action(async (opts) => {
    const key = opts.key;
    const validKeys = ["cloudflare-token", "vps-ip", "ssl-email", "ntfy-url", "ssh-login-alerts", "db-docker-linking", "pg-root-password", "mysql-root-password"];
    if (!validKeys.includes(key)) {
      console.error(chalk.red(`  Unknown config key: '${key}'`));
      if (["ntfy-topic", "ntfy-commands-topic"].includes(key)) {
        console.log(chalk.dim("  Topics are auto-generated now. Use 'portma ntfy-rotate' to change them."));
      }
      process.exit(1);
    }

    let value = opts.value;
    if (!value) {
      const hidden = ["cloudflare-token", "pg-root-password", "mysql-root-password"].includes(key);
      value = await prompt(`  Value for '${key}': `, hidden);
    }
    const localGuardKeys = ["ntfy-url", "ssh-login-alerts", "db-docker-linking"];
    if (localGuardKeys.includes(key)) {
      try {
        if (key === "ssh-login-alerts") {
          const mode = String(value || "").toLowerCase();
          if (!["off", "new", "all"].includes(mode)) throw new Error("Value must be: off | new | all");
          const config = reg.loadConfig();
          config.sshLoginAlertMode = mode;
          reg.saveConfig(config);
          reg.audit("SSH_LOGIN_ALERTS_SET", { mode });
          const desc = mode === "off" ? "disabled"
                     : mode === "all" ? "every successful SSH login"
                     : "successful SSH logins from new IPs only";
          console.log(chalk.green(`  SSH login alerts: ${desc}.`));
        } else if (key === "ntfy-url") {
          const config = reg.loadConfig();
          config.ntfyBaseUrl = value;
          reg.saveConfig(config);
          reg.audit("NTFY_URL_SET", { url: value });
          console.log(chalk.green(`  Ntfy base URL saved: ${value}.`));
          restartServiceIfManaged(); // take effect now (systemd-aware)
        } else if (key === "db-docker-linking") {
          const mode = String(value || "").toLowerCase();
          if (!["on", "off"].includes(mode)) throw new Error("Value must be: on | off");
          const config = reg.loadConfig();
          config.dbDockerLinking = (mode === "on");
          reg.saveConfig(config);
          reg.audit("DB_DOCKER_LINKING_SET", { enabled: config.dbDockerLinking });
          console.log(config.dbDockerLinking
            ? chalk.green("  Docker DB linking: ON — Docker deploys will wire apps to local docker-postgres-1/mysql-1/redis-1 containers.")
            : chalk.green("  Docker DB linking: OFF (default) — Portma won't touch database networking; apps use their own DATABASE_URL."));
        }
      } catch (e) {
        console.error(chalk.red(`  Error: ${e.message}`));
      }
      return;
    }

    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }

    try {
      const result = await apiCall("POST", "/api/config/set", { key, value }, token);
      console.log(chalk.green(`  ✓ ${result.message}`));
    } catch (e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// IGNORE COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("ignore <port>")
  .description("Add a port to the ignore list (watcher won't alert on it)")
  .option("--reason <reason>", "Reason for ignoring", "manual")
  .action(async (port, opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      await apiCall("POST", "/api/ignore", { port: parseInt(port), reason: opts.reason }, token);
      console.log(chalk.green(`  ✓ Port ${port} added to ignore list (${opts.reason})`));
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("unignore <port>")
  .description("Remove a port from the ignore list")
  .action(async (port) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      await apiCall("DELETE", `/api/ignore/${port}`, null, token);
      console.log(chalk.green(`  ✓ Port ${port} removed from ignore list`));
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("ignore-list")
  .description("Show all ignored ports")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const { ignoredPorts } = await apiCall("GET", "/api/ignore", null, token);
      console.log();
      if (!ignoredPorts?.length) {
        console.log(chalk.dim("  No ports in ignore list."));
      } else {
        console.log(chalk.bold.cyan("  Ignored Ports\n"));
        for (const e of ignoredPorts) {
          console.log(`  ${chalk.bold(String(e.port).padEnd(7))} ${chalk.dim(e.reason.padEnd(10))} ${chalk.dim(new Date(e.addedAt).toLocaleString())}`);
        }
      }
      console.log();
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("ignore-auto")
  .description("Auto-detect and ignore all currently unknown ports (useful after fresh start)")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const result = await apiCall("POST", "/api/ignore/auto", {}, token);
      if (result.added === 0) {
        console.log(chalk.dim("  No unknown ports found to ignore."));
      } else {
        console.log(chalk.green(`  ✓ Auto-ignored ${result.added} port(s): ${result.ports.join(", ")}`));
      }
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

// ════════════════════════════════════════════════════════════
// SUDO COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("sudo")
  .description("(Deprecated) Sudo session no longer needed — portman runs with required capabilities via systemd")
  .action(() => {
    console.log(chalk.green("  ✓ Portma now runs with required capabilities via systemd."));
    console.log(chalk.dim("  No sudo session needed. Scanning and lockdown work automatically."));
    console.log(chalk.dim("  If running outside systemd (dev mode), some features may be limited."));
  });

// ════════════════════════════════════════════════════════════
// SYSTEM SERVICE COMMANDS
// ════════════════════════════════════════════════════════════

program
  .command("install-service")
  .description("Install portma as a systemd service (auto-start on boot, auto-restart on crash)")
  .action(async () => {
    console.log(chalk.bold.cyan("\n  Installing portma system service...\n"));
    try {
      await installSystemdService();
      console.log(chalk.green("  ✓ Service installed and started."));
      console.log(chalk.green("  ✓ Portma will now survive reboots automatically."));
      console.log(chalk.dim("\n  Commands:"));
      console.log(chalk.dim("    sudo systemctl status portma"));
      console.log(chalk.dim("    sudo systemctl restart portma"));
      console.log(chalk.dim("    journalctl -u portma -f  (live logs)"));
    } catch(e) {
      console.error(chalk.red(`  ✗ ${e.message}`));
    }
  });

program
  .command("uninstall-service")
  .description("Remove the portma systemd service")
  .action(async () => {
    const { execSync } = require("child_process");
    const confirm = await prompt("  Remove portma system service? (yes/no): ");
    if (confirm !== "yes") { console.log("  Cancelled."); return; }
    try {
      execSync("sudo systemctl stop portma 2>/dev/null || true",    { stdio: "pipe" });
      execSync("sudo systemctl disable portma 2>/dev/null || true", { stdio: "pipe" });
      execSync("sudo rm -f /etc/systemd/system/portma.service",     { stdio: "pipe" });
      execSync("sudo systemctl daemon-reload",                       { stdio: "pipe" });
      console.log(chalk.green("  ✓ Service removed. Portma no longer starts on boot."));
      console.log(chalk.dim("  Your apps, registry, and data are untouched."));
    } catch(e) {
      console.error(chalk.red(`  Error: ${e.message}`));
    }
  });

// ════════════════════════════════════════════════════════════
// LOGOUT COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("logout")
  .description("Hard logout — immediately invalidates session token")
  .action(async () => {
    const token = loadToken();
    if (token) {
      try { await apiCall("POST", "/api/auth/logout", {}, token); } catch {}
    }
    clearToken();
    console.log(chalk.green("  ✓ Logged out. Session cleared."));
  });

// ════════════════════════════════════════════════════════════
// INTERNAL SERVICE COMMANDS
// ════════════════════════════════════════════════════════════

program
  .command("internal-list")
  .description("List all internal services and their addresses")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const { services } = await apiCall("GET", "/api/internal/services", null, token);
      console.log();
      if (!services.length) {
        console.log(chalk.dim("  No internal services registered."));
        console.log(chalk.dim("  Use: portman run --name X --cat internal --internal ..."));
      } else {
        console.log(chalk.bold.cyan("  Internal Services\n"));
        for (const svc of services) {
          console.log(`  ${chalk.bold(svc.name.padEnd(20))} port ${chalk.green(svc.port)} (${svc.runtime})`);
          console.log(chalk.dim(`    PM2 address:    http://localhost:7999/${svc.name}`));
          console.log(chalk.dim(`    Docker address: http://172.20.0.1:7999/${svc.name}`));
          console.log();
        }
      }
    } catch (e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("internal-reload")
  .description("Regenerate and reload the internal proxy config")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const result = await apiCall("POST", "/api/internal/reload", {}, token);
      console.log(chalk.green(`  ✓ Internal proxy reloaded. ${result.serviceCount} service(s) registered.`));
    } catch (e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

// ════════════════════════════════════════════════════════════
// DNS VALIDATE COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("dns-check <domain>")
  .description("Validate DNS records — auto-creates or fixes A record in Cloudflare if needed")
  .action(async (domain) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const result = await apiCall("POST", "/api/dns/validate", { domain }, token);
      console.log();
      if (result.message) {
        console.log(chalk.yellow(`  ${result.message}`));
        return;
      }
      for (const check of (result.checks || [])) {
        const icon = check.ok ? chalk.green("✓") : chalk.red("✗");
        console.log(`  ${icon} ${chalk.dim(check.check.padEnd(15))} ${check.detail}`);
      }
      console.log();
      if (result.ok) {
        console.log(chalk.green("  ✓ DNS is correctly configured. Ready to deploy."));
      } else {
        console.log(chalk.red("  ✗ DNS issues found. Fix before deploying."));
      }
      console.log();
    } catch (e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("set-visibility <name> <visibility>")
  .description("Set app visibility: internal or public")
  .action(async (name, visibility) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      await apiCall("PATCH", `/api/apps/${name}/visibility`, { visibility }, token);
      console.log(chalk.green(`  ✓ '${name}' visibility set to ${visibility}`));
    } catch (e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("backfill")
  .description("Auto-detect and register all running PM2 apps not yet in registry")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated. Run 'portman start' first.")); process.exit(1); }
    try {
      const result = await apiCall("POST", "/api/apps/backfill", {}, token);
      if (!result.registered || result.registered.length === 0) {
        console.log(chalk.dim("  All running apps are already registered."));
      } else {
        console.log(chalk.green(`\n  ✓ Backfilled ${result.registered.length} app(s):\n`));
        for (const app of result.registered) {
          console.log(`  ${chalk.bold(app.name.padEnd(25))} port ${chalk.green(app.port)} (${app.category})`);
        }
      }
      console.log();
    } catch(e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("register")
  .description("Manually register an existing running app into the portman registry")
  .requiredOption("--name <name>",     "App name (must match PM2 process name)")
  .requiredOption("--port <port>",     "Port the app is currently running on")
  .requiredOption("--cat <category>",  "Category: frontend|backend|internal|websocket|experimental|microservices|admin")
  .option("--runtime <runtime>",       "Runtime: pm2 (default)|docker|compose", "pm2")
  .option("--domain <domain>",         "Associated domain if any")
  .action(async (opts) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const result = await apiCall("POST", "/api/apps/register", {
        name:     opts.name,
        port:     parseInt(opts.port),
        category: opts.cat,
        runtime:  opts.runtime,
        domain:   opts.domain || null,
      }, token);
      console.log(chalk.green(`  ✓ '${opts.name}' registered on port ${opts.port} (${opts.cat})`));
    } catch(e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

// ════════════════════════════════════════════════════════════
// RECOVERY-ROTATE COMMAND (Fix 2)
// ════════════════════════════════════════════════════════════

program
  .command("recovery-rotate")
  .description("Generate a new recovery code (old one is invalidated)")
  .action(async () => {
    const pw   = await prompt("  Portman password: ", true);
    const totp = await prompt("  Authenticator code: ");
    const result = await authEng.authenticate(pw, totp);
    if (!result.ok) { console.log(chalk.red(`  Auth failed: ${result.error}`)); process.exit(1); }

    try {
      const registry    = reg.loadRegistry(pw);
      const newCode     = authEng.generateRecoveryCode();
      registry.recoveryCodeHash = authEng.hashRecoveryCode(newCode);
      delete registry.recoveryCodeUsedAt;
      reg.saveRegistry(registry, pw);
      reg.audit("RECOVERY_CODE_ROTATED");

      console.log(chalk.yellow("\n  ┌─────────────────────────────────────────┐"));
      console.log(chalk.yellow(`  │  New Recovery Code: ${chalk.bold(newCode)}  │`));
      console.log(chalk.yellow("  └─────────────────────────────────────────┘"));
      console.log(chalk.red("  Store this immediately. The old code is permanently invalidated.\n"));
    } catch(e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

// ════════════════════════════════════════════════════════════
// HEARTBEAT COMMAND (Feature 1)
// ════════════════════════════════════════════════════════════

program
  .command("heartbeat <seconds>")
  .description("Set heartbeat interval (10-3600 seconds, 0 to disable)")
  .action(async (seconds) => {
    await ensureServer();
    const token = loadToken();
    if (!token) { console.log(chalk.red("  Not authenticated.")); process.exit(1); }
    try {
      const s = parseInt(seconds);
      await apiCall("POST", "/api/config/set", { key: "heartbeat-interval", value: String(s) }, token);
      if (s === 0) {
        console.log(chalk.green("  ✓ Heartbeat disabled."));
      } else {
        console.log(chalk.green(`  ✓ Heartbeat set to every ${s} seconds.`));
      }
    } catch(e) { handleSessionError(e); console.error(chalk.red(`  Error: ${e.message}`)); }
  });

// ════════════════════════════════════════════════════════════
// STOP COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("stop")
  .description("Stop the Portman background server")
  .action(() => {
    const { execSync } = require("child_process");
    // Under systemd, stop the service (and disable auto-restart for this stop);
    // otherwise fall back to killing the actual server.js process.
    let stopped = false;
    try { execSync("systemctl is-active --quiet portma", { stdio: "pipe" });
          execSync("sudo systemctl stop portma", { stdio: "pipe" });
          stopped = true; console.log(chalk.green("  Service stopped (systemd).")); } catch {}
    if (!stopped) {
      exec(`pkill -f "${path.join(__dirname, "server.js")}"`, (err) => {
        if (err) console.log(chalk.dim("  Server was not running."));
        else     console.log(chalk.green("  Server stopped."));
      });
    }
    clearToken();
  });

// ════════════════════════════════════════════════════════════
// RESTART COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("restart")
  .description("Stop and restart the Portman server, then log in")
  .action(async () => {
    await restartServer();
  });

// ════════════════════════════════════════════════════════════
// UNINSTALL COMMAND
// ════════════════════════════════════════════════════════════

program
  .command("uninstall")
  .description("Remove all portman data (registry, config, audit log). Apps are not affected.")
  .action(async () => {
    console.log(chalk.red("\n  WARNING: This will permanently delete all portman data.\n"));
    console.log(chalk.dim("  Your running apps will NOT be affected — only portman's records.\n"));
    const confirm = await prompt("  Type 'uninstall' to confirm: ");
    if (confirm !== "uninstall") {
      console.log(chalk.yellow("  Uninstall cancelled."));
      return;
    }

    // Stop server
    exec(`pkill -f "${path.join(__dirname, "server.js")}"`, () => {});
    clearToken();
    console.log(chalk.dim("  Server stopped."));

    // Remove ~/.portman/
    const portmanDir = reg.PORTMAN_DIR;
    if (require("fs").existsSync(portmanDir)) {
      require("fs").rmSync(portmanDir, { recursive: true, force: true });
      console.log(chalk.green(`  ✓ Removed ${portmanDir}`));
    } else {
      console.log(chalk.dim("  No portman data directory found."));
    }

    console.log(chalk.green("\n  ✓ Portman data removed.\n"));
    console.log(chalk.dim("  To fully uninstall: npm uninstall -g portma\n"));
  });

// ════════════════════════════════════════════════════════════

program
  .command("metrics-start")
  .description("Start the local metrics-agent")
  .action(async () => {
    await ensureServer();
    const token = loadToken();
    if (token) {
      try {
        const result = await apiCall("POST", "/api/metrics/start", {}, token);
        console.log(chalk.green(`  Metrics agent started (PID ${result.pid}) on 127.0.0.1:9732.`));
        return;
      } catch (e) {
        handleSessionError(e);
        console.log(chalk.yellow(`  Server-managed start failed: ${e.message}`));
      }
    }

    const binary = resolveMetricsBinary();
    if (!binary) {
      console.log(chalk.red(`  metrics-agent binary not found for ${process.platform}-${process.arch}.`));
      console.log(chalk.dim(`  Build it with: cd metrics-agent && go build -o portma-metrics-${process.platform}-${process.arch} .`));
      process.exit(1);
    }
    const child = spawn(binary, ["--port", "9732"], {
      detached: true,
      stdio:    "ignore",
    });
    child.unref();
    try {
      await waitForLocalMetricsAgent();
      console.log(chalk.green(`  Metrics agent started (PID ${child.pid}) on 127.0.0.1:9732.`));
    } catch (e) {
      console.log(chalk.red(`  Metrics agent did not become ready: ${e.message}`));
      process.exit(1);
    }
  });

// ── Shared ntfy helpers (single source of truth = the registry) ──
function printPairingBundle(registry) {
  const config = reg.loadConfig();
  const bundle = {
    type:    "portman_guard_pairing",
    version: cfg.PORTMAN_VERSION,
    ntfyUrl: config.ntfyBaseUrl || "https://ntfy.sh",
    alertsTopic:   registry.ntfyAlertsTopic,
    commandsTopic: registry.ntfyCommandsTopic,
    e2eKeyHex:     registry.ntfyE2EKey,
    hmacSecret:    registry.ntfyHmacSecret,
    authToken:     config.ntfyAuthToken || undefined, // Phase 2: optional ntfy auth
  };
  const json = JSON.stringify(bundle);
  console.log(chalk.bold.cyan("\n  Portman Guard Pairing QR\n"));
  console.log(chalk.yellow("  Contains the E2E key + HMAC secret + auto-generated topics."));
  console.log(chalk.yellow("  Scan it on your phone: Settings → Re-scan pairing QR.\n"));
  qrcode.generate(json, { small: true });
  console.log(chalk.dim("\n  Pairing bundle JSON:\n"));
  console.log(json);
}

// Restart the portma service if it's managed by systemd, so config changes
// actually take effect (the old in-process restart was a no-op under systemd).
function restartServiceIfManaged() {
  const { execSync } = require("child_process");
  let managed = false;
  try { execSync("systemctl is-active --quiet portma", { stdio: "pipe" }); managed = true; } catch {}
  if (!managed) {
    console.log(chalk.dim("  (portma not running under systemd — restart it manually if it's running.)"));
    return false;
  }
  try {
    execSync("sudo systemctl restart portma", { stdio: "pipe" });
    console.log(chalk.green("  ✓ portma service restarted (systemd) — changes are live."));
    return true;
  } catch (e) {
    console.log(chalk.yellow(`  ⚠ Auto-restart failed (${e.message}). Run: sudo systemctl restart portma`));
    return false;
  }
}

// Ensure all ntfy material exists, write it through the ONE atomic path,
// optionally rotating first. Then reprint the QR and restart the service.
async function ntfyApply(pw, { rotateTopics = false, rotateKeys = false } = {}) {
  const registry = reg.loadRegistry(pw);
  if (rotateTopics) { registry.ntfyAlertsTopic = null; registry.ntfyCommandsTopic = null; }
  if (rotateKeys)   { registry.ntfyE2EKey = null; registry.ntfyHmacSecret = null; delete registry.ntfyE2ESalt; }
  reg.ensureNtfyConfig(registry);   // fills any missing token/topics/E2E/HMAC
  reg.saveRegistry(registry, pw);
  reg.persistWatcherKey(registry);  // atomic mirror → tokens/topics/keys can't drift
  reg.audit("NTFY_APPLY", { rotateTopics, rotateKeys });
  printPairingBundle(registry);
  restartServiceIfManaged();
}

program
  .command("guard-pairing")
  .description("Reprint the Portma Guard pairing QR (ensures ntfy config is consistent)")
  .option("--rotate-e2e",  "Also rotate the E2E key + HMAC secret before printing")
  .option("--rotate-hmac", "Alias of --rotate-e2e (rotates E2E + HMAC)")
  .action(async (opts) => {
    const pw = await prompt("  Portman password: ", true);
    try {
      await ntfyApply(pw, { rotateKeys: !!(opts.rotateE2e || opts.rotateHmac) });
      console.log(chalk.green("\n  Now scan the QR on your phone (Settings → Re-scan pairing QR).\n"));
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); process.exit(1); }
  });

program
  .command("ntfy-init")
  .description("Repair/initialize ntfy config consistently (fixes drift) and reprint the QR")
  .action(async () => {
    const pw = await prompt("  Portman password: ", true);
    console.log(chalk.bold.cyan("\n  Re-initializing ntfy config from the registry…\n"));
    try {
      await ntfyApply(pw, {}); // ensure + atomic write + restart, no rotation
      console.log(chalk.green("\n  ✓ ntfy config repaired. Re-scan the QR on your phone.\n"));
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); process.exit(1); }
  });

program
  .command("ntfy-rotate")
  .description("Rotate the ntfy topics (and optionally E2E+HMAC), then reprint the QR")
  .option("--keys", "Also rotate the E2E key + HMAC secret")
  .action(async (opts) => {
    const pw = await prompt("  Portman password: ", true);
    const ans = await prompt(chalk.yellow("  Rotating disconnects the phone until you re-scan. Continue? (yes/no): "));
    if (ans.toLowerCase() !== "yes") { console.log("  Cancelled."); return; }
    console.log(chalk.bold.cyan("\n  Rotating ntfy topics…\n"));
    try {
      await ntfyApply(pw, { rotateTopics: true, rotateKeys: !!opts.keys });
      console.log(chalk.green("\n  ✓ Rotated. Re-scan the QR on your phone (Settings → Re-scan pairing QR).\n"));
    } catch (e) { console.error(chalk.red(`  Error: ${e.message}`)); process.exit(1); }
  });

program
  .command("metrics-stop")
  .description("Stop the local metrics-agent")
  .action(async () => {
    if (await isServerRunning()) {
      const token = loadToken();
      if (token) {
        try {
          const result = await apiCall("POST", "/api/metrics/stop", {}, token);
          if (result.stopped) console.log(chalk.green(`  Metrics agent stopped (PID ${result.pid}).`));
          else console.log(chalk.dim("  Metrics agent was not running."));
          return;
        } catch (e) {
          handleSessionError(e);
          console.log(chalk.yellow(`  Server-managed stop failed: ${e.message}`));
        }
      }
    }

    const cmd = process.platform === "win32"
      ? `taskkill /F /IM portma-metrics.exe`
      : `pkill -f "portma-metrics"`;
    exec(cmd, (err) => {
      if (err) console.log(chalk.dim("  Metrics agent was not running."));
      else     console.log(chalk.green("  Metrics agent stopped."));
    });
  });

program
  .command("mobile-pair")
  .description("Register a Guard device Ed25519 public key in the encrypted registry")
  .option("--pubkey <key>", "Ed25519 public key from mobile app")
  .option("--name <name>",  "Device name", "Mobile Device")
  .action(async (opts) => {
    const pw = await prompt("  Portman password: ", true);
    const pubkey = opts.pubkey || await prompt("  Paste public key from mobile app: ");
    try {
      const clean = pubkey.trim();
      if (!clean.startsWith("ed25519:")) throw new Error("Public key must start with ed25519:");
      const registry = reg.loadRegistry(pw);
      if (!registry.mobileDevices) registry.mobileDevices = [];
      const existing = registry.mobileDevices.findIndex(d => d.pubkey === clean);
      const entry = {
        id: existing >= 0 ? registry.mobileDevices[existing].id : crypto.randomBytes(8).toString("hex"),
        pubkey: clean,
        deviceName: opts.name,
        pairedAt: existing >= 0 ? registry.mobileDevices[existing].pairedAt : new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      if (existing >= 0) registry.mobileDevices[existing] = { ...registry.mobileDevices[existing], ...entry };
      else registry.mobileDevices.push(entry);
      reg.saveRegistry(registry, pw);
      reg.audit("MOBILE_DEVICE_PAIRED", { id: entry.id, deviceName: opts.name });
      console.log(chalk.green(`  Device paired. ID: ${entry.id}`));
      await offerRestart(); // watcher must reload the paired device list
    } catch(e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("mobile-list")
  .description("List paired mobile devices")
  .action(async () => {
    const pw = await prompt("  Portman password: ", true);
    try {
      const registry = reg.loadRegistry(pw);
      const devices = (registry.mobileDevices || []).map(d => ({
        id: d.id,
        deviceName: d.deviceName || "Mobile Device",
        pairedAt: d.pairedAt,
        pubkey: d.pubkey,
      }));
      if (!devices.length) { console.log(chalk.dim("  No devices paired.")); return; }
      console.log(chalk.bold.cyan("\n  Paired Mobile Devices\n"));
      for (const d of devices) {
        console.log(`  ${chalk.bold(d.id)}  ${chalk.white(d.deviceName)}  paired ${new Date(d.pairedAt).toLocaleDateString()}`);
      }
      console.log();
    } catch(e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .command("mobile-revoke <deviceId>")
  .description("Revoke a paired mobile device's access")
  .action(async (deviceId) => {
    const pw = await prompt("  Portman password: ", true);
    try {
      const registry = reg.loadRegistry(pw);
      const before = (registry.mobileDevices || []).length;
      registry.mobileDevices = (registry.mobileDevices || []).filter(d => d.id !== deviceId);
      if (registry.mobileDevices.length === before) throw new Error("Device not found");
      reg.saveRegistry(registry, pw);
      reg.audit("MOBILE_DEVICE_REVOKED", { id: deviceId });
      console.log(chalk.green(`  Device ${deviceId} revoked.`));
      console.log(chalk.dim("  Restart Portman so the watcher reloads the paired device list."));
    } catch(e) { console.error(chalk.red(`  Error: ${e.message}`)); }
  });

program
  .name("portma")
  .description("ESEGAMES VPS Port Manager v2")
  .version(cfg.PORTMAN_VERSION);

program.parse(process.argv);

if (!process.argv.slice(2).length) {
  program.outputHelp();
}
