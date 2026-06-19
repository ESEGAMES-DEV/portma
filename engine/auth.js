// ================================================================
// PORTMAN ENGINE — auth.js
// Two independent credential layers:
//   1. Portman password + TOTP → session token (30min hard)
//   2. Watcher token → always-on, watcher.key only
// (Sudo sessions are deprecated — scanning and lockdown now use
//  OS-level capabilities granted via systemd, not interactive sudo.)
// ================================================================

const crypto  = require("crypto");
const { authenticator } = require("otplib");
const qrcode  = require("qrcode-terminal");
const reg     = require("./registry");

// Accept the previous + next 30s TOTP window (±1 step). This absorbs the
// in-flight expiry race (code generated at second 29, verified at second 31)
// and minor phone↔VPS clock skew — the #1 cause of "Invalid TOTP" on mobile
// commands. ±1 step = ±30s tolerance, still well within safe bounds.
authenticator.options = { window: 1 };

// ── In-memory session state ───────────────────────────────────
let _sessionToken   = null;
let _sessionExpiry  = null;   // hard ceiling, no extension
let _portmanPassword = null;  // kept in memory during session for registry ops

const { SESSION_TOKEN_TTL_MS } = require("../config");

// ── Session token (30 min HARD — no extension on activity) ───
function createSession(portmanPassword) {
  _sessionToken    = crypto.randomBytes(32).toString("hex");
  _sessionExpiry   = Date.now() + SESSION_TOKEN_TTL_MS;
  _portmanPassword = portmanPassword;
  return _sessionToken;
}

function validateSessionToken(token) {
  if (!_sessionToken || !token) return false;
  if (Date.now() > _sessionExpiry)  { destroySession(); return false; }
  // Constant-time comparison to prevent timing attacks
  try {
    return crypto.timingSafeEqual(
      Buffer.from(_sessionToken, "hex"),
      Buffer.from(token, "hex")
    );
  } catch { return false; }
}

function destroySession() {
  _sessionToken    = null;
  _sessionExpiry   = null;
  _portmanPassword = null;
}

function getSessionPassword() { return _portmanPassword; }

function sessionStatus() {
  if (!_sessionToken || Date.now() > _sessionExpiry) return { active: false };
  return {
    active:    true,
    expiresIn: Math.max(0, Math.round((_sessionExpiry - Date.now()) / 1000)),
    expiresAt: new Date(_sessionExpiry).toISOString(),
  };
}

// ── TOTP ──────────────────────────────────────────────────────
function generateTOTPSecret() {
  return authenticator.generateSecret();
}

function generateTOTPQR(secret, label = "PORTMAN") {
  const otpauth = authenticator.keyuri(label, "PORTMAN-VPS", secret);
  return new Promise((resolve) => {
    qrcode.generate(otpauth, { small: true }, (qr) => resolve({ qr, otpauth }));
  });
}

function verifyTOTP(token, secret) {
  try {
    return authenticator.verify({ token: String(token), secret });
  } catch { return false; }
}

// ── Recovery code ─────────────────────────────────────────────
function generateRecoveryCode() {
  // Format: XXXX-XXXX-XXXX-XXXX-XXXX (human readable)
  const raw = crypto.randomBytes(10).toString("hex").toUpperCase();
  return raw.match(/.{1,4}/g).join("-");
}

function hashRecoveryCode(code) {
  // Store as SHA-256 hash — recovery code is high-entropy so no salt needed
  return crypto.createHash("sha256").update(code.replace(/-/g, "")).digest("hex");
}

function verifyRecoveryCode(inputCode, storedHash) {
  const inputHash = hashRecoveryCode(inputCode);
  try {
    return crypto.timingSafeEqual(
      Buffer.from(inputHash, "hex"),
      Buffer.from(storedHash, "hex")
    );
  } catch { return false; }
}

// ── Password verification (without full decrypt) ──────────────
// We store a PBKDF2 hash of the portman password in the registry
// This lets us verify the password before attempting full decrypt
function hashPortmanPassword(password, salt) {
  const s = salt || crypto.randomBytes(32).toString("hex");
  const h = crypto.pbkdf2Sync(password, s, 310000, 32, "sha256").toString("hex");
  return { hash: `${s}:${h}`, salt: s };
}

function verifyPortmanPassword(password, storedHash) {
  try {
    const [salt, hash] = storedHash.split(":");
    const { hash: computed } = hashPortmanPassword(password, salt);
    const [, computedHash] = computed.split(":");
    return crypto.timingSafeEqual(
      Buffer.from(hash, "hex"),
      Buffer.from(computedHash, "hex")
    );
  } catch { return false; }
}

// ── Full authentication flow ──────────────────────────────────
// Returns { ok, token, error }
async function authenticate(portmanPassword, totpToken, useRecovery = false) {
  let registry;

  // Step 1: Load and decrypt registry (verifies password implicitly via GCM auth tag)
  try {
    registry = reg.loadRegistry(portmanPassword);
  } catch (e) {
    reg.audit("AUTH_FAIL", { reason: "bad_password", error: e.message });
    return { ok: false, error: "Invalid password." };
  }

  // Step 2: TOTP or recovery code
  if (useRecovery) {
    if (registry.recoveryCodeHash === "__USED__") {
      reg.audit("AUTH_FAIL", { reason: "recovery_code_already_used" });
      return { ok: false, error: "Recovery code has already been used and is no longer valid. Run: portman recovery-rotate" };
    }
    if (!verifyRecoveryCode(totpToken, registry.recoveryCodeHash)) {
      reg.audit("AUTH_FAIL", { reason: "bad_recovery_code" });
      return { ok: false, error: "Invalid recovery code." };
    }
    // Invalidate recovery code after use — one-time only
    registry.recoveryCodeHash = "__USED__";
    registry.recoveryCodeUsedAt = new Date().toISOString();
    reg.saveRegistry(registry, portmanPassword);
    reg.audit("RECOVERY_CODE_USED", {
      warning: "Recovery code has been invalidated. Generate a new one with: portman recovery-rotate"
    });
  } else {
    if (!verifyTOTP(totpToken, registry.totpSecret)) {
      reg.audit("AUTH_FAIL", { reason: "bad_totp" });
      return { ok: false, error: "Invalid authenticator code." };
    }
  }

  // Step 3: Create session
  const token = createSession(portmanPassword);
  reg.audit("AUTH_OK", { method: useRecovery ? "recovery" : "totp" });
  return { ok: true, token, expiresIn: SESSION_TOKEN_TTL_MS / 1000 };
}

module.exports = {
  createSession,
  validateSessionToken,
  destroySession,
  getSessionPassword,
  sessionStatus,
  generateTOTPSecret,
  generateTOTPQR,
  verifyTOTP,
  generateRecoveryCode,
  hashRecoveryCode,
  verifyRecoveryCode,
  hashPortmanPassword,
  verifyPortmanPassword,
  authenticate,
};
