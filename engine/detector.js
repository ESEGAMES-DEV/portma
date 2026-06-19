// ================================================================
// PORTMAN ENGINE — detector.js
// Scans app source for hardcoded ports before launch
// Supports: Node.js, Python, PHP, Ruby, Go
// Blocks if hardcoded with no env fallback
// Warns if env fallback exists (allows injection to override)
// Skips entirely for Docker (host port mapping handles it)
// ================================================================

const fs   = require("fs");
const path = require("path");
const { DETECTOR_RULES, detectLanguage } = require("../config");

const MAX_SCAN_DEPTH  = 3;   // how many levels of imports to follow
const MAX_FILE_SIZE   = 512 * 1024; // 512KB — skip huge generated files

// ── Resolve entry file ────────────────────────────────────────
function resolveEntry(workingDir, entryFile, language) {
  if (entryFile && entryFile !== "npm") {
    const abs = path.isAbsolute(entryFile)
      ? entryFile
      : path.join(workingDir, entryFile);
    if (fs.existsSync(abs)) return abs;
  }

  // Try common entry patterns for the language
  const rules = language ? DETECTOR_RULES[language] : null;
  const patterns = rules?.entryPatterns || [];
  for (const p of patterns) {
    const abs = path.join(workingDir, p);
    if (fs.existsSync(abs)) return abs;
  }

  return null;
}

// ── Scan a single file for hardcoded ports ────────────────────
function scanFile(filePath, language) {
  if (!fs.existsSync(filePath)) return { hardcoded: [], safe: false };

  const stat = fs.statSync(filePath);
  if (stat.size > MAX_FILE_SIZE) return { hardcoded: [], safe: false };

  const content = fs.readFileSync(filePath, "utf8");
  const rules   = DETECTOR_RULES[language];
  if (!rules) return { hardcoded: [], safe: false };

  const safe = rules.safe.test(content);

  // Reset regex lastIndex before scanning
  rules.hardcoded.lastIndex = 0;
  const hardcoded = [];
  let match;
  while ((match = rules.hardcoded.exec(content)) !== null) {
    // Find which capture group has the port number
    const port = match.slice(1).find((g) => g !== undefined);
    if (port) {
      // Find line number
      const lineNum = content.slice(0, match.index).split("\n").length;
      hardcoded.push({
        port:    parseInt(port),
        line:    lineNum,
        snippet: match[0].trim().slice(0, 80),
        file:    filePath,
      });
    }
  }

  return { hardcoded, safe };
}

// ── Collect files to scan (entry + shallow imports) ──────────
function collectFiles(entryFile, language, workingDir) {
  const files   = new Set([entryFile]);
  const rules   = DETECTOR_RULES[language];
  if (!rules) return [entryFile];

  // Shallow: scan files in same directory with same extension
  const dir = path.dirname(entryFile);
  const exts = rules.extensions;

  function walkDir(dirPath, depth) {
    if (depth > MAX_SCAN_DEPTH) return;
    let entries;
    try { entries = fs.readdirSync(dirPath); } catch { return; }
    for (const name of entries) {
      if (name.startsWith(".") || name === "node_modules" || name === "vendor" ||
          name === "__pycache__" || name === ".git") continue;
      const full = path.join(dirPath, name);
      const stat = fs.statSync(full);
      if (stat.isDirectory()) {
        walkDir(full, depth + 1);
      } else if (exts.includes(path.extname(name).toLowerCase())) {
        files.add(full);
      }
    }
  }

  walkDir(workingDir, 0);
  return Array.from(files);
}

// ── Main detector function ────────────────────────────────────
// Returns: { ok, blocked, warnings, findings }
//   ok       = safe to launch
//   blocked  = hardcoded port found with no env reference
//   warnings = env fallback found (injection will override — allowed but noted)
//   findings = array of { file, line, port, snippet }

function detectHardcodedPorts(workingDir, entryFile, language) {
  // Docker: skip entirely — host port mapping handles it
  if (!language || language === "docker" || language === "compose") {
    return { ok: true, blocked: false, warnings: [], findings: [] };
  }

  const rules = DETECTOR_RULES[language];
  if (!rules) {
    // Unknown language — warn but don't block
    return {
      ok:       true,
      blocked:  false,
      warnings: [`Unknown runtime '${language}' — cannot verify port usage. Proceeding with caution.`],
      findings: [],
    };
  }

  const entry = resolveEntry(workingDir, entryFile, language);
  if (!entry) {
    return {
      ok:       true,
      blocked:  false,
      warnings: [`Could not find entry file in ${workingDir} — skipping port scan.`],
      findings: [],
    };
  }

  const allFiles = collectFiles(entry, language, workingDir);
  const allFindings  = [];
  let   anySafe      = false;

  for (const file of allFiles) {
    const { hardcoded, safe } = scanFile(file, language);
    if (safe) anySafe = true;
    allFindings.push(...hardcoded);
  }

  if (allFindings.length === 0) {
    // No hardcoded ports found at all
    return { ok: true, blocked: false, warnings: [], findings: [] };
  }

  if (anySafe) {
    // Has hardcoded ports BUT also has env-based port reading
    // PORT injection will override the fallback — allowed, but warn
    return {
      ok:       true,
      blocked:  false,
      warnings: allFindings.map((f) =>
        `Port ${f.port} hardcoded at ${path.relative(workingDir, f.file)}:${f.line} ` +
        `(env injection will override)`
      ),
      findings: allFindings,
    };
  }

  // Hardcoded ports found, NO env reference — BLOCK
  return {
    ok:      false,
    blocked: true,
    warnings: [],
    findings: allFindings,
    message: buildBlockMessage(workingDir, allFindings, language),
  };
}

function buildBlockMessage(workingDir, findings, language) {
  const fix = {
    node:   "Use: const PORT = process.env.PORT || YOUR_DEFAULT",
    python: "Use: port = int(os.environ.get('PORT', YOUR_DEFAULT))",
    php:    "Use: $port = getenv('PORT') ?: YOUR_DEFAULT",
    ruby:   "Use: port = ENV.fetch('PORT', YOUR_DEFAULT).to_i",
    go:     "Use: port := os.Getenv(\"PORT\"); if port == \"\" { port = \"YOUR_DEFAULT\" }",
  };

  const lines = [
    `BLOCKED: App has hardcoded port(s) with no environment variable fallback.`,
    `Portman cannot safely inject the correct port. Fix the following:`,
    "",
  ];

  for (const f of findings) {
    lines.push(`  ${path.relative(workingDir, f.file)}:${f.line}  →  ${f.snippet}`);
  }

  lines.push("", `Fix (${language}): ${fix[language] || "Read port from environment variable PORT"}`);
  return lines.join("\n");
}

module.exports = { detectHardcodedPorts, resolveEntry, scanFile };
