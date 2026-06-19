#!/usr/bin/env node
// Maintainer tool — cross-compiles the prebuilt metrics-agent binaries that
// ship in the npm package. Run this (with Go installed) before `npm publish`:
//
//   npm run build:agents
//
// Produces ELF binaries for the two arches that cover ~99% of Linux VPSes.
"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const dir = path.join(__dirname, "..", "metrics-agent");
const targets = [
  { GOOS: "linux", GOARCH: "amd64", out: "portma-metrics-linux-x64" },
  { GOOS: "linux", GOARCH: "arm64", out: "portma-metrics-linux-arm64" },
];

for (const t of targets) {
  console.log(`[build:agents] ${t.GOOS}/${t.GOARCH} -> ${t.out}`);
  const r = spawnSync("go", ["build", "-trimpath", "-ldflags=-s -w", "-o", t.out, "."], {
    cwd: dir,
    stdio: "inherit",
    env: { ...process.env, GOOS: t.GOOS, GOARCH: t.GOARCH, CGO_ENABLED: "0" },
  });
  if (r.status !== 0) {
    console.error(`[build:agents] FAILED building ${t.out}`);
    process.exit(1);
  }
}
console.log("[build:agents] done — binaries ready to publish.");
