#!/usr/bin/env node
// Runs automatically after `npm install`. npm preserves the exec bit on the
// `bin` entry, but the prebuilt metrics-agent binaries need it set too. This
// makes a global install "just work" with no manual chmod.
"use strict";

const fs = require("fs");
const path = require("path");

if (process.platform === "win32") process.exit(0); // no exec bit on Windows

const root = path.join(__dirname, "..");
const targets = [
  path.join(root, "index.js"),
  path.join(root, "metrics-agent", `portma-metrics-${process.platform}-${process.arch}`),
];

for (const t of targets) {
  try {
    if (fs.existsSync(t)) {
      fs.chmodSync(t, 0o755);
      console.log(`[portma] chmod +x ${path.relative(root, t)}`);
    }
  } catch (e) {
    // Non-fatal: the server self-heals the agent's exec bit on first start too.
    console.warn(`[portma] could not chmod ${t}: ${e.message}`);
  }
}
