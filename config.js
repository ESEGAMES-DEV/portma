// ================================================================
// PORTMAN CONFIG — Schema rules and port ranges only
// No secrets live here. Secrets live in ~/.portman/
// ================================================================

const PORTMAN_VERSION = "2.4.1";
const PORTMAN_SERVER_PORT  = 9731; // portman's own port, never managed
const INTERNAL_PROXY_PORT  = 7999; // internal service proxy, fixed

// ================================================================
// PORT RANGES — Open Source Configuration
// ================================================================
// These ranges define which port numbers belong to which category.
//
// TO CUSTOMISE FOR YOUR INFRASTRUCTURE:
// Edit the RANGES object below. You can modify existing ranges or
// add entirely new categories. The dashboard, CLI, and watcher all
// read from this object.
//
// RULES:
//   • Ranges must not overlap with each other
//   • Avoid ports below 1024 (OS reserved)
//   • Portman's own ports (9731, 7999) are always excluded
//   • System DB ports (3306, 5432, 6379) are always excluded
//   • After changing: portman ignores existing apps that now fall
//     outside their registered category — rescan and backfill
//
// ADDING A NEW CATEGORY:
//   "ml-services": { start: 8100, end: 8199, label: "ML Services", color: "#bd93f9" },
//
// COLOR VALUES: Any valid hex color for dashboard display
// ================================================================
const RANGES = {
  frontend:     { start: 3000, end: 3099, label: "Frontend Apps",    color: "#3498db" },
  backend:      { start: 4000, end: 4999, label: "Backend APIs",     color: "#00ff87" },
  internal:     { start: 5000, end: 5099, label: "Internal APIs",    color: "#9b59b6" },
  websocket:    { start: 6000, end: 6099, label: "WebSockets",       color: "#1abc9c" },
  experimental: { start: 7000, end: 7099, label: "Experimental",     color: "#ff6b35" },
  microservices:{ start: 8000, end: 8099, label: "Microservices",    color: "#f39c12" },
  admin:        { start: 9000, end: 9099, label: "Admin Dashboards", color: "#e91e63" },
};

// Fixed system ports — never reassigned, never flagged as wrong
const SYSTEM_PORTS = [22, 53, 80, 443, 9731, 9732, 7999];

// Fixed database ports — internal only
const DATABASE_PORTS = {
  3306: "MySQL",
  5432: "PostgreSQL",
  6379: "Redis",
};

// Ports to always ignore in watcher (VS Code tunnel etc.)
const IGNORED_PORTS = [35149];

// Grace period before lockdown kills an unknown port (seconds)
const LOCKDOWN_GRACE_SECONDS = 60;

// Watcher polling interval (seconds)
const WATCHER_INTERVAL_SECONDS = 15;

// Session token hard expiry (milliseconds) — no extension
const SESSION_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutes hard

// ── Language-specific hardcoded port patterns ─────────────────
// Each entry: { pattern: RegExp, envPattern: RegExp, language }
// pattern      = matches a hardcoded port (bad)
// envPattern   = matches env-based port with optional fallback (ok)

const DETECTOR_RULES = {
  node: {
    extensions: [".js", ".mjs", ".cjs", ".ts"],
    entryPatterns: ["server.js", "index.js", "app.js", "main.js", "src/index.js"],
    // Hardcoded: .listen(3000) or .listen(3000, or PORT = 3000
    hardcoded: /\.listen\(\s*(\d{2,5})\s*[,)]|(?:const|let|var)\s+PORT\s*=\s*(\d{2,5})\s*[;\n]/g,
    // Safe: process.env.PORT || 3000 or process.env.PORT
    safe: /process\.env\.PORT/,
  },
  python: {
    extensions: [".py"],
    entryPatterns: ["main.py", "app.py", "server.py", "run.py", "manage.py"],
    hardcoded: /\.run\([^)]*port\s*=\s*(\d{2,5})|uvicorn\.run\([^)]*port\s*=\s*(\d{2,5})|gunicorn.*:(\d{2,5})/g,
    safe: /os\.environ\.get\(\s*["']PORT["']|os\.getenv\(\s*["']PORT["']/,
  },
  php: {
    extensions: [".php"],
    entryPatterns: ["index.php", "server.php", "artisan"],
    hardcoded: /php\s+-S\s+\S+:(\d{2,5})|stream_socket_server\([^)]*:(\d{2,5})/g,
    safe: /\$_ENV\[["']PORT["']\]|getenv\(\s*["']PORT["']\)|APP_PORT/,
  },
  ruby: {
    extensions: [".rb"],
    entryPatterns: ["config.ru", "server.rb", "app.rb", "config/puma.rb"],
    hardcoded: /set\s+:port,\s*(\d{2,5})|\.listen\(\s*(\d{2,5})|port\s+(\d{2,5})/g,
    safe: /ENV\[["']PORT["']\]|ENV\.fetch\(\s*["']PORT["']/,
  },
  go: {
    extensions: [".go"],
    entryPatterns: ["main.go", "server.go", "cmd/main.go"],
    hardcoded: /ListenAndServe\(\s*["']:(\d{2,5})["']|ListenAndServeTLS\(\s*["']:(\d{2,5})["']/g,
    safe: /os\.Getenv\(\s*["']PORT["']\)|os\.LookupEnv\(\s*["']PORT["']/,
  },
};

// ── Runtime detection from entry file ────────────────────────
function detectLanguage(entryFile) {
  if (!entryFile) return null;
  const ext = require("path").extname(entryFile).toLowerCase();
  for (const [lang, rules] of Object.entries(DETECTOR_RULES)) {
    if (rules.extensions.includes(ext)) return lang;
  }
  // Special cases
  if (entryFile === "npm" || entryFile.endsWith("package.json")) return "node";
  return null;
}

function getRangeForPort(port) {
  for (const [key, range] of Object.entries(RANGES)) {
    if (port >= range.start && port <= range.end) return { key, ...range };
  }
  return null;
}

function isSystemPort(port) {
  return SYSTEM_PORTS.includes(port) || port in DATABASE_PORTS || IGNORED_PORTS.includes(port);
}

function isDatabasePort(port) {
  return port in DATABASE_PORTS;
}

module.exports = {
  PORTMAN_VERSION,
  INTERNAL_PROXY_PORT,
  PORTMAN_SERVER_PORT,
  RANGES,
  SYSTEM_PORTS,
  DATABASE_PORTS,
  IGNORED_PORTS,
  LOCKDOWN_GRACE_SECONDS,
  WATCHER_INTERVAL_SECONDS,
  SESSION_TOKEN_TTL_MS,
  DETECTOR_RULES,
  detectLanguage,
  getRangeForPort,
  isSystemPort,
  isDatabasePort,
};
