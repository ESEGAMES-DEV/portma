// ================================================================
// PORTMAN ENGINE — cloudflare.js
// Cloudflare API v4 integration
// Zone lookup from domain (handles subdomains correctly)
// SSL/TLS mode get/set for automated Certbot flow
// DNS check — verify domain resolves to this VPS before SSL
// ================================================================

const fetch = require("node-fetch");
const dns   = require("dns").promises;
const reg   = require("./registry");

const CF_API = "https://api.cloudflare.com/client/v4";

// ── Get stored Cloudflare token ───────────────────────────────
function getCFToken(portmanPassword) {
  const registry = reg.loadRegistry(portmanPassword);
  return registry.cloudflareToken || null;
}

// ── Store Cloudflare token ────────────────────────────────────
function setCFToken(token, portmanPassword) {
  const registry = reg.loadRegistry(portmanPassword);
  registry.cloudflareToken = token;
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("CF_TOKEN_SET");
}

// ── Cloudflare API call ───────────────────────────────────────
async function cfAPI(method, endpoint, token, body) {
  const res = await fetch(`${CF_API}${endpoint}`, {
    method,
    headers: {
      "Authorization": `Bearer ${token}`,
      "Content-Type":  "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!data.success) {
    const errors = (data.errors || []).map((e) => e.message).join(", ");
    throw new Error(`Cloudflare API error: ${errors}`);
  }
  return data;
}

// ── Extract root domain from any subdomain ────────────────────
// "api-sub.your-domain.com" → "your-domain.com"
// "your-domain.com" → "your-domain.com"
function extractRootDomain(domain) {
  const parts = domain.split(".");
  // Try progressively shorter suffixes until zone matches
  // Returns array of candidates to try, longest first
  const candidates = [];
  for (let i = parts.length - 2; i >= 0; i--) {
    candidates.push(parts.slice(i).join("."));
  }
  return candidates; // e.g. ["sub.your-domain.com", "your-domain.com", "com"]
}

// ── Find Cloudflare Zone ID for a domain ─────────────────────
async function findZoneID(domain, token) {
  const candidates = extractRootDomain(domain);

  for (const candidate of candidates) {
    try {
      const data = await cfAPI("GET", `/zones?name=${encodeURIComponent(candidate)}&status=active`, token);
      if (data.result?.length > 0) {
        return { zoneId: data.result[0].id, zoneName: candidate };
      }
    } catch { continue; }
  }

  throw new Error(
    `Domain '${domain}' not found in your Cloudflare account. ` +
    `Make sure it's added to Cloudflare and the API token has Zone:Read permissions.`
  );
}

// ── Get current SSL/TLS mode for a zone ──────────────────────
async function getSSLMode(zoneId, token) {
  const data = await cfAPI("GET", `/zones/${zoneId}/settings/ssl`, token);
  return data.result?.value || "unknown";
  // Possible values: "off", "flexible", "full", "strict"
}

// ── Set SSL/TLS mode for a zone ───────────────────────────────
async function setSSLMode(zoneId, mode, token) {
  await cfAPI("PATCH", `/zones/${zoneId}/settings/ssl`, token, { value: mode });
}

// ── DNS check — verify domain points to this VPS ─────────────
async function checkDNS(domain, expectedIP) {
  try {
    const addresses = await dns.resolve4(domain);
    if (addresses.includes(expectedIP)) {
      return { ok: true, resolvedTo: addresses };
    }
    return {
      ok:     false,
      reason: `Domain resolves to ${addresses.join(", ")} but expected ${expectedIP}. DNS may not have propagated yet — wait 2–5 minutes and retry.`,
    };
  } catch (e) {
    return {
      ok:     false,
      reason: `Could not resolve '${domain}': ${e.message}. Make sure the DNS A record is set in Cloudflare.`,
    };
  }
}

// ── Parse Certbot error output ────────────────────────────────
function parseCertbotError(output) {
  const lower = output.toLowerCase();

  if (lower.includes("connection refused") || lower.includes("timeout") ||
      lower.includes("no route to host") || lower.includes("nodename nor servname")) {
    return {
      type:    "dns",
      message: "Certbot could not reach the domain. DNS has likely not propagated yet. Wait 2–5 minutes and retry.",
    };
  }

  if (lower.includes("too many requests") || lower.includes("rate limit")) {
    return {
      type:    "ratelimit",
      message: "Let's Encrypt rate limit reached (5 certs per domain per week). Wait before retrying.",
    };
  }

  if (lower.includes("redirect") || lower.includes("https") || lower.includes("cloudflare")) {
    return {
      type:    "cloudflare_ssl",
      message: "Certbot failed — this usually means Cloudflare SSL mode is not set to Off. Set it to Off (not secure), retry, then set it back to Full (strict).",
    };
  }

  if (lower.includes("permission denied") || lower.includes("eacces")) {
    return {
      type:    "permission",
      message: "Permission denied. Make sure you have sudo access.",
    };
  }

  return {
    type:    "unknown",
    message: "Certbot failed. Raw output shown above.",
  };
}

// ── Full automated SSL install ────────────────────────────────
// If CF token available: auto-switches SSL mode, runs certbot, restores
// If no CF token: warns user, runs certbot, parses errors
async function installSSL({ domain, portmanPassword, sslEmail, onLog }) {
  const log = (msg) => { onLog && onLog(msg); };
  if (!/^[a-zA-Z0-9][a-zA-Z0-9\-_.]*\.[a-zA-Z]{2,}$/.test(domain)) {
    throw new Error(`Invalid domain '${domain}'.`);
  }
  if (sslEmail && !/^[^\s"'`;$\\]+@[^\s"'`;$\\]+\.[^\s"'`;$\\]+$/.test(sslEmail)) {
    throw new Error("Invalid SSL email configured.");
  }
  const safeDomain = domain.toLowerCase();

  log(`[ssl] Starting SSL install for ${safeDomain}...`);

  // 1. Get VPS IP and check DNS
  const config     = reg.loadConfig();
  const vpsIP      = config.vpsIp;

  if (vpsIP) {
    log(`[ssl] Checking DNS: ${safeDomain} → ${vpsIP}...`);
    const dnsCheck = await checkDNS(safeDomain, vpsIP);
    if (!dnsCheck.ok) {
      log(`[ssl][warn] ${dnsCheck.reason}`);
      log(`[ssl] Proceeding anyway — Certbot will give a clearer error if DNS is wrong.`);
    } else {
      log(`[ssl] ✓ DNS resolves correctly to ${vpsIP}`);
    }
  } else {
    log(`[ssl][warn] VPS IP not configured. Skipping DNS check. Set it with: portman config set vps-ip YOUR_IP`);
  }

  // 2. Cloudflare SSL mode management
  let cfToken   = null;
  let zoneId    = null;
  let prevMode  = null;

  try {
    cfToken = getCFToken(portmanPassword);
  } catch {}

  if (cfToken) {
    try {
      log(`[ssl][cf] Looking up Cloudflare zone for '${safeDomain}'...`);
      const zone = await findZoneID(safeDomain, cfToken);
      zoneId   = zone.zoneId;
      prevMode = await getSSLMode(zoneId, cfToken);
      log(`[ssl][cf] Zone: ${zone.zoneName} | Current SSL mode: ${prevMode}`);

      if (prevMode !== "off") {
        log(`[ssl][cf] Setting SSL mode to 'off' for Certbot challenge...`);
        await setSSLMode(zoneId, "off", cfToken);
        log(`[ssl][cf] ✓ SSL mode set to off. Waiting 3s for propagation...`);
        await new Promise((r) => setTimeout(r, 3000));
      } else {
        log(`[ssl][cf] SSL mode already off. Proceeding.`);
      }
    } catch (e) {
      log(`[ssl][cf][warn] Cloudflare API failed: ${e.message}`);
      log(`[ssl][cf][warn] Proceeding without automatic SSL mode switching.`);
      log(`[ssl][warn] ⚠ Make sure Cloudflare SSL mode is set to 'Off (not secure)' before continuing.`);
      cfToken = null; // fall through to manual warning path
    }
  } else {
    log(`[ssl][warn] No Cloudflare API token configured.`);
    log(`[ssl][warn] ⚠ IMPORTANT: Set Cloudflare SSL mode to 'Off (not secure)' before SSL installs.`);
    log(`[ssl][warn]   If Cloudflare is set to Full (Strict), Certbot WILL fail.`);
    log(`[ssl][warn]   After SSL installs successfully, set it back to Full (Strict).`);
    log(`[ssl][warn]   To automate this: portman config set cloudflare-token YOUR_TOKEN`);
  }

  // 3. Run Certbot
  log(`[ssl] Running Certbot for ${safeDomain}...`);
  let certbotSuccess = false;
  let certbotOutput  = "";

  try {
    const { exec } = require("child_process");

    // Prefer passwordless certbot via sudoers rule (Change 1 in setup adds this)
    const isPasswordless = await new Promise((resolve) => {
      exec("sudo -n certbot --version 2>/dev/null", (err) => resolve(!err));
    });

    const emailFlag = sslEmail
      ? `--email ${sslEmail} --agree-tos`
      : "--register-unsafely-without-email --agree-tos";
    const certbotBase = `--nginx -d ${safeDomain} ${emailFlag} -n --keep-until-expiring`;

    let certbotCmd;
    if (isPasswordless) {
      log("[ssl] Certbot sudoers rule detected — running passwordless.");
    } else {
      log("[ssl][warn] No certbot sudoers rule detected — attempting sudo certbot (works as root or via NOPASSWD).");
    }
    certbotCmd = `sudo -n certbot ${certbotBase} 2>&1`;

    certbotOutput = await new Promise((resolve, reject) => {
      exec(certbotCmd, { maxBuffer: 1024 * 1024 * 5 }, (err, stdout) => {
        if (err) return reject(new Error(stdout || err.message));
        resolve(stdout);
      });
    });
    certbotSuccess = true;
    log(`[ssl] ✓ SSL certificate installed for ${safeDomain}`);
  } catch (e) {
    certbotOutput = e.message;
    log(`[ssl][error] Certbot failed:`);
    // Show raw output
    for (const line of certbotOutput.split("\n").filter(Boolean)) {
      log(`[ssl][certbot] ${line}`);
    }
    // Parse and give specific advice
    const parsed = parseCertbotError(certbotOutput);
    log(`[ssl][diagnose] ${parsed.message}`);
  }

  // 4. Restore Cloudflare SSL mode
  if (cfToken && zoneId && prevMode && prevMode !== "off") {
    try {
      log(`[ssl][cf] Restoring SSL mode to '${prevMode}'...`);
      await setSSLMode(zoneId, prevMode, cfToken);
      log(`[ssl][cf] ✓ SSL mode restored to '${prevMode}'`);
    } catch (e) {
      log(`[ssl][cf][warn] Could not restore SSL mode: ${e.message}`);
      log(`[ssl][cf][warn] ⚠ Manually set Cloudflare SSL back to Full (Strict) now!`);
    }
  }

  if (certbotSuccess) {
    reg.audit("SSL_INSTALLED", { domain: safeDomain });
  } else {
    reg.audit("SSL_FAILED", { domain: safeDomain, output: certbotOutput.slice(0, 500) });
  }

  return { success: certbotSuccess, log: [] }; // log sent via onLog callback
}


// ── Check A record (IPv4) ─────────────────────────────────────
async function checkARecord(domain, expectedIP, token) {
  const { zoneId } = await findZoneID(domain, token);
  const data = await cfAPI("GET", `/zones/${zoneId}/dns_records?type=A&name=${encodeURIComponent(domain)}`, token);
  const records = data.result || [];

  if (records.length === 0) {
    return { ok: false, reason: `No A record found for '${domain}'. Add an A record in Cloudflare pointing to ${expectedIP}.` };
  }

  const match = records.find((r) => r.content === expectedIP);
  if (!match) {
    return {
      ok: false,
      reason: `A record for '${domain}' points to ${records.map((r) => r.content).join(", ")} but expected ${expectedIP}. Update it in Cloudflare.`,
      currentIPs: records.map((r) => r.content),
    };
  }

  return { ok: true, record: match };
}

// ── Check AAAA record (IPv6) ──────────────────────────────────
async function checkAAAARecord(domain, expectedIPv6, token) {
  const { zoneId } = await findZoneID(domain, token);
  const data = await cfAPI("GET", `/zones/${zoneId}/dns_records?type=AAAA&name=${encodeURIComponent(domain)}`, token);
  const records = data.result || [];

  if (records.length === 0) {
    return { ok: false, reason: `No AAAA record found for '${domain}'. Add an AAAA record pointing to ${expectedIPv6}, or skip IPv6 check.` };
  }

  const match = expectedIPv6 ? records.find((r) => r.content === expectedIPv6) : records[0];
  if (expectedIPv6 && !match) {
    return {
      ok: false,
      reason: `AAAA record for '${domain}' points to ${records.map((r) => r.content).join(", ")} but expected ${expectedIPv6}.`,
    };
  }

  return { ok: true, record: match || records[0] };
}

// ── Full DNS validation before deploy ─────────────────────────
async function validateDNS({ domain, vpsIPv4, vpsIPv6, token }) {
  const results = { domain, checks: [], ok: true, errors: [] };

  // 1. Check zone exists
  let zoneId, zoneName;
  try {
    const zone = await findZoneID(domain, token);
    zoneId   = zone.zoneId;
    zoneName = zone.zoneName;
    results.checks.push({ check: "zone_exists", ok: true, detail: `Zone: ${zoneName}` });
  } catch (e) {
    results.ok = false;
    results.errors.push(e.message);
    results.checks.push({ check: "zone_exists", ok: false, detail: e.message });
    return results; // Can't continue without zone
  }

  // 2. Check A record (required if vpsIPv4 configured)
  if (vpsIPv4) {
    let aData;
    try {
      aData = await cfAPI("GET", `/zones/${zoneId}/dns_records?type=A&name=${encodeURIComponent(domain)}`, token);
    } catch(e) {
      results.ok = false;
      results.errors.push(`Could not fetch DNS records: ${e.message}`);
      return results;
    }

    const records = aData.result || [];

    if (records.length === 0) {
      // No A record exists — create it automatically
      results.checks.push({ check: "a_record", ok: false, detail: `No A record found. Creating → ${vpsIPv4}` });
      try {
        await cfAPI("POST", `/zones/${zoneId}/dns_records`, token, {
          type: "A",
          name: domain,
          content: vpsIPv4,
          proxied: false,
          ttl: 1,
        });
        results.checks.push({ check: "a_record_created", ok: true, detail: `A record created → ${vpsIPv4}. Waiting 10s for propagation...` });
        results.autoCreated = true;
        // Wait for propagation
        await new Promise(r => setTimeout(r, 10000));
      } catch(e) {
        results.ok = false;
        results.errors.push(`Failed to create A record: ${e.message}`);
        return results;
      }
    } else {
      const match = records.find(r => r.content === vpsIPv4);
      if (!match) {
        // Wrong IP — update the existing record automatically
        const existing = records[0];
        results.checks.push({ check: "a_record", ok: false, detail: `A record points to ${existing.content}, expected ${vpsIPv4}. Updating...` });
        try {
          await cfAPI("PATCH", `/zones/${zoneId}/dns_records/${existing.id}`, token, {
            content: vpsIPv4,
            proxied: false,
          });
          results.checks.push({ check: "a_record_updated", ok: true, detail: `A record updated → ${vpsIPv4}` });
          results.autoUpdated = true;
          await new Promise(r => setTimeout(r, 5000));
        } catch(e) {
          results.ok = false;
          results.errors.push(`Failed to update A record: ${e.message}`);
          return results;
        }
      } else {
        results.checks.push({ check: "a_record", ok: true, detail: `A record → ${vpsIPv4} ✓` });
      }
    }
  }

  // 3. Check AAAA record (optional, only if vpsIPv6 configured)
  if (vpsIPv6) {
    const aaaaCheck = await checkAAAARecord(domain, vpsIPv6, token);
    results.checks.push({ check: "aaaa_record", ok: aaaaCheck.ok, detail: aaaaCheck.reason || `AAAA record → ${vpsIPv6} ✓` });
    if (!aaaaCheck.ok) { results.ok = false; results.errors.push(aaaaCheck.reason); }
  }

  return results;
}

// ── Add DNS record ────────────────────────────────────────────
async function addDNSRecord({ domain, type, content, proxied, token }) {
  const { zoneId } = await findZoneID(domain, token);
  // Extract subdomain name from full domain
  // "api.your-domain.com" in zone "your-domain.com" → name = "api"
  const data = await cfAPI("POST", `/zones/${zoneId}/dns_records`, token, {
    type:    type || "A",
    name:    domain,
    content: content,
    proxied: proxied !== false, // default proxied=true
    ttl:     1, // auto TTL
  });
  return data.result;
}

// ── Remove DNS record for a subdomain ────────────────────────
// Safety: refuses to delete root domain records
async function removeDNSRecord({ domain, token }) {
  const { zoneId, zoneName } = await findZoneID(domain, token);

  // Safety check — don't allow deleting root domain
  if (domain === zoneName || domain === `www.${zoneName}`) {
    throw new Error(
      `Cannot remove DNS record for root domain '${domain}'. Only subdomain records can be removed.`
    );
  }

  // Find all records for this exact domain
  const data = await cfAPI("GET", `/zones/${zoneId}/dns_records?name=${encodeURIComponent(domain)}`, token);
  const records = data.result || [];

  if (records.length === 0) {
    return { removed: 0, message: `No DNS records found for '${domain}'.` };
  }

  // Delete all A and AAAA records for this subdomain
  let removed = 0;
  for (const record of records) {
    if (["A", "AAAA", "CNAME"].includes(record.type)) {
      await cfAPI("DELETE", `/zones/${zoneId}/dns_records/${record.id}`, token);
      removed++;
    }
  }

  return { removed, domain, message: `Removed ${removed} DNS record(s) for '${domain}'.` };
}

module.exports = {
  getCFToken,
  setCFToken,
  findZoneID,
  getSSLMode,
  setSSLMode,
  checkDNS,
  checkARecord,
  checkAAAARecord,
  validateDNS,
  addDNSRecord,
  removeDNSRecord,
  installSSL,
  parseCertbotError,
};
