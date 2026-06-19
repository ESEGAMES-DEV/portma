// ================================================================
// PORTMAN ENGINE — registry.js
// AES-256-GCM encrypted registry
// PBKDF2 key derivation from portman password
// App lifecycle: reserved → active → inactive → deleted
// ================================================================

const crypto = require("crypto");
const fs     = require("fs");
const path   = require("path");
const os     = require("os");

const PORTMAN_DIR  = path.join(os.homedir(), ".portman");
const REGISTRY_PATH = path.join(PORTMAN_DIR, "registry.enc");
const CONFIG_PATH   = path.join(PORTMAN_DIR, "config.json");
const AUDIT_PATH    = path.join(PORTMAN_DIR, "audit.log");
const WATCHER_KEY_PATH = path.join(PORTMAN_DIR, "watcher.key");

const PBKDF2_ITERATIONS = 310000; // NIST recommended minimum 2023
const PBKDF2_KEYLEN     = 32;
const PBKDF2_DIGEST     = "sha256";
const SALT_LEN          = 32;
const IV_LEN            = 12;  // GCM standard
const AUTH_TAG_LEN      = 16;

// ── Ensure ~/.portman/ exists with correct permissions ────────
function ensurePortmanDir() {
  if (!fs.existsSync(PORTMAN_DIR)) {
    fs.mkdirSync(PORTMAN_DIR, { recursive: true, mode: 0o700 });
  }
}

// ── Derive AES key from password + salt via PBKDF2 ───────────
function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);
}

// ── Encrypt an object to a buffer ────────────────────────────
function encrypt(obj, password) {
  const salt      = crypto.randomBytes(SALT_LEN);
  const iv        = crypto.randomBytes(IV_LEN);
  const key       = deriveKey(password, salt);
  const cipher    = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag   = cipher.getAuthTag();
  // Layout: [salt(32)][iv(12)][authTag(16)][ciphertext]
  return Buffer.concat([salt, iv, authTag, encrypted]);
}

// ── Decrypt a buffer back to an object ───────────────────────
function decrypt(buf, password) {
  if (buf.length < SALT_LEN + IV_LEN + AUTH_TAG_LEN + 1) {
    throw new Error("Registry file is corrupted or too small.");
  }
  let offset  = 0;
  const salt    = buf.slice(offset, offset + SALT_LEN);    offset += SALT_LEN;
  const iv      = buf.slice(offset, offset + IV_LEN);      offset += IV_LEN;
  const authTag = buf.slice(offset, offset + AUTH_TAG_LEN); offset += AUTH_TAG_LEN;
  const ciphertext = buf.slice(offset);
  const key     = deriveKey(password, salt);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString("utf8"));
}

// ── Load registry from disk ───────────────────────────────────
function loadRegistry(password) {
  if (!fs.existsSync(REGISTRY_PATH)) {
    throw new Error("Registry not found. Run 'portman setup' first.");
  }
  const buf = fs.readFileSync(REGISTRY_PATH);
  return decrypt(buf, password);
}

// ── Save registry to disk (atomic write) ─────────────────────
function saveRegistry(data, password) {
  ensurePortmanDir();
  const tmpPath = REGISTRY_PATH + ".tmp";
  const encrypted = encrypt(data, password);
  fs.writeFileSync(tmpPath, encrypted, { mode: 0o600 });

  // Verify the temp file decrypts correctly before replacing
  const verify = decrypt(fs.readFileSync(tmpPath), password);
  if (!verify || !verify.apps) {
    fs.unlinkSync(tmpPath);
    throw new Error("Registry write verification failed — original preserved.");
  }

  fs.renameSync(tmpPath, REGISTRY_PATH);
  fs.chmodSync(REGISTRY_PATH, 0o600);
}

// ── Watcher key file (session-independent daemon credentials) ─
// Stores ntfyTopic + optionally e2eKeyHex + hmacSecret so the
// watcher can always encrypt without needing the user session.
function saveWatcherKey(ntfyTopic, watcherToken, extra = {}) {
  ensurePortmanDir();
  const encrypted = encrypt({ ntfyTopic, ...extra }, watcherToken);
  fs.writeFileSync(WATCHER_KEY_PATH, encrypted, { mode: 0o600 });
}

function loadWatcherKey(watcherToken) {
  if (!fs.existsSync(WATCHER_KEY_PATH)) return null;
  try {
    const buf = fs.readFileSync(WATCHER_KEY_PATH);
    return decrypt(buf, watcherToken);
  } catch {
    return null;
  }
}

// ── ntfy auto-config (single source of truth = the registry) ──
// Generate a random, unguessable topic name. Topics are secrets when the
// ntfy server is open (no auth), so they must not be human-chosen.
function generateTopic(prefix) {
  return `${prefix}_${crypto.randomBytes(16).toString("hex")}`;
}

// Ensure the registry holds all ntfy material (topics, E2E key, HMAC, watcher
// token). Auto-generates anything missing. Returns true if it changed.
function ensureNtfyConfig(registry) {
  let changed = false;
  if (!registry.watcherToken)      { registry.watcherToken      = crypto.randomBytes(32).toString("hex"); changed = true; }
  if (!registry.ntfyAlertsTopic)   { registry.ntfyAlertsTopic   = generateTopic("pma_a"); changed = true; }
  if (!registry.ntfyCommandsTopic) { registry.ntfyCommandsTopic = generateTopic("pma_c"); changed = true; }
  if (!registry.ntfyE2EKey)        { registry.ntfyE2EKey        = crypto.randomBytes(32).toString("hex"); changed = true; }
  if (!registry.ntfyHmacSecret)    { registry.ntfyHmacSecret    = crypto.randomBytes(32).toString("hex"); changed = true; }
  return changed;
}

// ── THE single atomic write path for the always-on daemon ─────
// The registry (password-encrypted) is the ONE source of truth. This mirrors
// its ntfy material into watcher.key (encrypted with the STABLE watcherToken)
// and syncs config._watcherTokenHint to that same token. Because both halves
// are written from registry.watcherToken every time, the three token copies
// can NEVER drift again — which was the cause of every "decrypts:false" /
// "No Ntfy topic configured" failure.
function persistWatcherKey(registry) {
  if (!registry.watcherToken) throw new Error("registry.watcherToken missing — run setup.");
  const token = registry.watcherToken;
  // Preserve session-independent state that lives ONLY in watcher.key (mobile
  // ignores added with no active login) so a rebuild here can't drop them.
  const existing = loadWatcherKey(token) || {};
  // All daemon secrets in one encrypted blob, keyed by the stable token.
  saveWatcherKey(registry.ntfyAlertsTopic || null, token, {
    ntfyCommandsTopic: registry.ntfyCommandsTopic || null,
    e2eKeyHex:         registry.ntfyE2EKey        || null,
    hmacSecret:        registry.ntfyHmacSecret    || null,
    mobileIgnoredPorts: Array.isArray(existing.mobileIgnoredPorts) ? existing.mobileIgnoredPorts : [],
  });
  // The plaintext bootstrap hint is the ONLY thing the server reads without a
  // password; it must always equal registry.watcherToken.
  const config = loadConfig();
  config._watcherTokenHint = token;
  saveConfig(config);
}

// ── Plain config (vpsUser, portmanPort only) ─────────────────
function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return {};
  return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
}

function saveConfig(data) {
  ensurePortmanDir();
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(data, null, 2), { mode: 0o600 });
}

// ── Watcher token derivation (Fix 4) ─────────────────────────
// Derives a stable token from the registry file's salt bytes.
// No plaintext token needed in config.json.
function deriveWatcherToken(registryBuf) {
  const salt = registryBuf.slice(0, 32);
  return crypto.pbkdf2Sync("portman-watcher", salt, 1000, 32, "sha256").toString("hex");
}

function loadWatcherTokenFromRegistry() {
  // The watcher token is the STABLE registry.watcherToken, mirrored to
  // config._watcherTokenHint by persistWatcherKey(). The old salt-derived
  // approach changed on every registry save (new salt) and silently broke
  // watcher.key decryption — that was the root drift bug. Always use the hint.
  try {
    const hint = loadConfig()._watcherTokenHint;
    if (hint) return hint;
  } catch {}
  return null;
}

// ── Audit log with integrity chain (Fix 6) ───────────────────
// Seed from last entry in existing log so chain survives restarts
function _loadLastAuditHash() {
  if (!fs.existsSync(AUDIT_PATH)) return "genesis";
  try {
    const content = fs.readFileSync(AUDIT_PATH, "utf8");
    const lines   = content.trim().split("\n").filter(Boolean);
    if (!lines.length) return "genesis";
    const last = JSON.parse(lines[lines.length - 1]);
    return last.hash || "genesis";
  } catch { return "genesis"; }
}

let _lastAuditHash = _loadLastAuditHash();

function audit(event, details = {}) {
  ensurePortmanDir();

  const entry = {
    ts:    new Date().toISOString(),
    event,
    prev:  _lastAuditHash,
    ...details,
  };

  const entryStr    = JSON.stringify(entry);
  _lastAuditHash    = crypto.createHash("sha256").update(entryStr).digest("hex");
  entry.hash        = _lastAuditHash;

  fs.appendFileSync(AUDIT_PATH, JSON.stringify(entry) + "\n", { mode: 0o644 });
}

// ── Registry operations ───────────────────────────────────────

// Default empty registry structure
function emptyRegistry() {
  return {
    version: "2.0.0",
    apps: [],
    ignoredPorts: [],   // {port, reason:"manual"|"auto"|"startup", addedAt}
    watcherToken: null,
    totpSecret:   null,
    recoveryCode: null,
    passwordHash: null,
    createdAt: new Date().toISOString(),
  };
}

// ── Ignored ports helpers ─────────────────────────────────────
function addIgnoredPort(registry, port, reason) {
  if (!registry.ignoredPorts) registry.ignoredPorts = [];
  if (registry.ignoredPorts.find((e) => e.port === port)) return registry;
  registry.ignoredPorts.push({ port, reason: reason || "manual", addedAt: new Date().toISOString() });
  return registry;
}

function removeIgnoredPort(registry, port) {
  if (!registry.ignoredPorts) return registry;
  registry.ignoredPorts = registry.ignoredPorts.filter((e) => e.port !== port);
  return registry;
}

function getIgnoredPorts(registry) {
  return (registry.ignoredPorts || []).map((e) => e.port);
}

// ── Mobile ignores in watcher.key (session-independent) ───────
// A signed mobile ignore_port command is its own authorization (Ed25519 +
// TOTP), so it must take effect immediately and survive restarts WITHOUT the
// password-protected registry. We store these in watcher.key, which the
// always-on watcher can read/write with the stable watcher token. On the next
// login they are reconciled back into the registry so CLI/dashboard stay in sync.
function addWatcherIgnoredPort(watcherToken, port, reason) {
  if (!watcherToken) return [];
  const data = loadWatcherKey(watcherToken) || {};
  const list = Array.isArray(data.mobileIgnoredPorts) ? data.mobileIgnoredPorts : [];
  if (!list.find((e) => e.port === port)) {
    list.push({ port, reason: reason || "mobile", addedAt: new Date().toISOString() });
  }
  // Re-encrypt the whole blob, preserving every existing field.
  const { ntfyTopic = null, ...extra } = data;
  extra.mobileIgnoredPorts = list;
  saveWatcherKey(ntfyTopic, watcherToken, extra);
  return list;
}

function getWatcherIgnoredPorts(watcherToken) {
  if (!watcherToken) return [];
  const data = loadWatcherKey(watcherToken);
  return data && Array.isArray(data.mobileIgnoredPorts) ? data.mobileIgnoredPorts : [];
}

// Add or update an app entry
function upsertApp(registry, app) {
  const idx = registry.apps.findIndex((a) => a.name === app.name);
  const entry = {
    name:         app.name,
    port:         app.port,
    category:     app.category,
    runtime:      app.runtime,
    language:     app.language,
    entryFile:    app.entryFile || null,
    workingDir:   app.workingDir || null,
    internalPort: app.internalPort || null,
    pid:          app.pid          || null,
    domain:       app.domain       || null, // associated domain/subdomain
    visibility:   app.visibility   || "public", // public | internal
    status:       app.status       || "active",
    registeredAt: app.registeredAt || new Date().toISOString(),
    updatedAt:    new Date().toISOString(),
  };

  if (idx >= 0) {
    registry.apps[idx] = { ...registry.apps[idx], ...entry };
  } else {
    registry.apps.push(entry);
  }
  return registry;
}

// Get a single app by name or port
function getApp(registry, query) {
  if (typeof query === "number") {
    return registry.apps.find((a) => a.port === query && a.status !== "deleted");
  }
  return registry.apps.find((a) => a.name === query && a.status !== "deleted");
}

// Set app status
function setAppStatus(registry, name, status) {
  const app = registry.apps.find((a) => a.name === name);
  if (!app) throw new Error(`App '${name}' not found in registry.`);
  app.status    = status;
  app.updatedAt = new Date().toISOString();
  return registry;
}

// Get all active (non-deleted) apps
function activeApps(registry) {
  return registry.apps.filter((a) => a.status !== "deleted");
}

module.exports = {
  PORTMAN_DIR,
  REGISTRY_PATH,
  CONFIG_PATH,
  AUDIT_PATH,
  WATCHER_KEY_PATH,
  ensurePortmanDir,
  deriveKey,
  encrypt,
  decrypt,
  loadRegistry,
  saveRegistry,
  saveWatcherKey,
  loadWatcherKey,
  generateTopic,
  ensureNtfyConfig,
  persistWatcherKey,
  loadConfig,
  saveConfig,
  deriveWatcherToken,
  loadWatcherTokenFromRegistry,
  audit,
  emptyRegistry,
  addIgnoredPort,
  removeIgnoredPort,
  getIgnoredPorts,
  addWatcherIgnoredPort,
  getWatcherIgnoredPorts,
  upsertApp,
  getApp,
  setAppStatus,
  activeApps,
};
