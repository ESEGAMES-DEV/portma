// ================================================================
// PORTMAN ENGINE — internal-proxy.js
// Manages a dedicated nginx proxy for internal service routing
// Both PM2 and Docker services register here
// All services reachable via http://internal.portman/<service-name>
// Proxy runs on 172.20.0.1:7999 (fixed gateway of shared-infra network)
// ================================================================

const fs   = require("fs");
const path = require("path");
const { exec } = require("child_process");
const reg  = require("./registry");

const PROXY_PORT        = 7999;
const PROXY_HOST        = "0.0.0.0"; // listens on all interfaces
const PROXY_CONF_PATH   = "/etc/nginx/sites-available/portman-internal";
const PROXY_ENABLED_PATH= "/etc/nginx/sites-enabled/portman-internal";
const INTERNAL_HOSTNAME = "internal.portman";

// ── Run a command ─────────────────────────────────────────────
function run(cmd) {
  return new Promise((resolve, reject) => {
    exec(cmd, { maxBuffer: 1024 * 1024 * 5 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout?.trim() || "");
    });
  });
}

// ── Generate nginx internal proxy config ─────────────────────
function generateProxyConfig(services) {
  if (!services.length) {
    // Minimal valid config when no services registered
    return `# PORTMAN internal proxy — no services registered yet
server {
    listen ${PROXY_PORT};
    server_name ${INTERNAL_HOSTNAME};
    location / {
        return 503 "No internal services registered";
    }
}
`;
  }

  const upstreams = services.map((svc) => {
    const target = svc.runtime === "docker"
      ? `${svc.dockerServiceName || svc.name}:${svc.internalPort || 3000}`
      : `127.0.0.1:${svc.port}`;

    return `upstream portman_${svc.name.replace(/[^a-zA-Z0-9_]/g, "_")} {
    server ${target};
    keepalive 32;
}`;
  }).join("\n\n");

  const locations = services.map((svc) => {
    const upstreamName = `portman_${svc.name.replace(/[^a-zA-Z0-9_]/g, "_")}`;
    return `    location /${svc.name}/ {
        proxy_pass         http://${upstreamName}/;
        proxy_http_version 1.1;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Internal-Service "${svc.name}";
        proxy_read_timeout 30s;
    }

    location = /${svc.name} {
        return 301 /${svc.name}/;
    }`;
  }).join("\n\n");

  return `# PORTMAN internal proxy — auto-generated, do not edit manually
# Services: ${services.map((s) => s.name).join(", ")}

${upstreams}

server {
    listen ${PROXY_PORT};
    server_name ${INTERNAL_HOSTNAME};

    access_log /var/log/nginx/portman-internal-access.log;
    error_log  /var/log/nginx/portman-internal-error.log;

    # Health check
    location /portman-health {
        return 200 "portman-internal-proxy ok";
        add_header Content-Type text/plain;
    }

    # Service list endpoint
    location /portman-services {
        return 200 '${JSON.stringify(services.map((s) => ({ name: s.name, port: s.port, runtime: s.runtime })))}';
        add_header Content-Type application/json;
    }

${locations}

    location / {
        return 404 "Service not found. Available: ${services.map((s) => `/${s.name}`).join(", ")}";
    }
}
`;
}

// ── Get all internal services from registry ───────────────────
function getInternalServices(registry) {
  return (registry.apps || []).filter(
    (a) => a.visibility === "internal" && a.status === "active"
  );
}

// ── Write and reload internal proxy config ────────────────────
async function reloadInternalProxy(registry, sudoExec) {
  const services = getInternalServices(registry);
  const config   = generateProxyConfig(services);

  // Write to temp file, copy with sudo
  const tmpPath = `/tmp/portman_internal_proxy_${Date.now()}.conf`;
  fs.writeFileSync(tmpPath, config, { mode: 0o644 });

  try {
    await sudoExec(`cp "${tmpPath}" "${PROXY_CONF_PATH}"`);
    fs.unlinkSync(tmpPath);

    // Symlink if not exists
    try {
      await sudoExec(`ln -s "${PROXY_CONF_PATH}" "${PROXY_ENABLED_PATH}" 2>/dev/null || true`);
    } catch {}

    // Test and reload
    await sudoExec("nginx -t");
    await sudoExec("systemctl reload nginx");

    return { ok: true, serviceCount: services.length };
  } catch (e) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw e;
  }
}

// ── Get address for a service (for use in other apps) ─────────
function getServiceAddress(serviceName, callerRuntime) {
  // Docker callers use the gateway IP to reach the proxy
  // PM2 callers use localhost
  if (callerRuntime === "docker") {
    return `http://172.20.0.1:${PROXY_PORT}/${serviceName}`;
  }
  return `http://localhost:${PROXY_PORT}/${serviceName}`;
}

// ── Check if internal proxy is running ────────────────────────
async function isProxyRunning() {
  try {
    const http = require("http");
    return new Promise((resolve) => {
      const req = http.get(
        `http://127.0.0.1:${PROXY_PORT}/portman-health`,
        (res) => resolve(res.statusCode === 200)
      );
      req.setTimeout(2000, () => { req.destroy(); resolve(false); });
      req.on("error", () => resolve(false));
    });
  } catch {
    return false;
  }
}

module.exports = {
  PROXY_PORT,
  INTERNAL_HOSTNAME,
  generateProxyConfig,
  getInternalServices,
  reloadInternalProxy,
  getServiceAddress,
  isProxyRunning,
};
