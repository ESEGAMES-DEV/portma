#!/usr/bin/env node
// ============================================================================
// PORTMA stress-test app — trigger CPU / RAM load on demand to test thresholds.
//
// It listens on a port (so portman sees it as a real app you can register),
// and exposes simple HTTP controls to spike CPU and RAM. The load runs INSIDE
// this process, so the metrics agent attributes the CPU/RAM to this PID — which
// is exactly what you need to test per-app + global threshold alerts.
//
// Pure Node, zero dependencies.
//
//   node stress.js                 # listens on :4500 (override: --port 4600)
//
// Control it (from the same box):
//   curl -X POST 'http://127.0.0.1:4500/cpu?seconds=30&cores=2'   # 2 cores, 30s
//   curl -X POST  http://127.0.0.1:4500/cpu/stop
//   curl -X POST 'http://127.0.0.1:4500/ram?mb=500'               # hold 500 MB
//   curl -X POST  http://127.0.0.1:4500/ram/free
//   curl          http://127.0.0.1:4500/                          # status
//
// Typical test:
//   1. In the app: set CPU warn low (e.g. 20%) and RAM warn low.
//   2. curl the /cpu and /ram endpoints above.
//   3. Watch the threshold WARN / DANGER alerts fire on your phone.
//   4. Hit /cpu/stop and /ram/free to recover.
// ============================================================================

const http = require("http");
const os = require("os");
const { Worker, isMainThread, parentPort } = require("worker_threads");

// ── Worker thread: busy-loop one CPU core until told to stop ────────────────
if (!isMainThread) {
  let run = true;
  parentPort.on("message", (m) => { if (m === "stop") run = false; });
  (function spin() {
    // Tight math loop — keeps a core near 100%. Yields every ~50ms so the
    // "stop" message can be processed.
    const until = Date.now() + 50;
    while (Date.now() < until) { Math.sqrt(Math.random() * Math.random()); }
    if (run) setImmediate(spin); else parentPort.postMessage("stopped");
  })();
  return;
}

// ── Main process ────────────────────────────────────────────────────────────
const portArg = process.argv.indexOf("--port");
const PORT = portArg > -1 ? parseInt(process.argv[portArg + 1], 10) : 4500;
const MAX_CORES = os.cpus().length;

let cpuWorkers = [];
let cpuTimer = null;
let ramBlocks = []; // array of Buffers we deliberately keep referenced

function stopCpu() {
  if (cpuTimer) { clearTimeout(cpuTimer); cpuTimer = null; }
  for (const w of cpuWorkers) { try { w.postMessage("stop"); w.terminate(); } catch {} }
  cpuWorkers = [];
}

function startCpu(cores, seconds) {
  stopCpu();
  cores = Math.max(1, Math.min(cores || 1, MAX_CORES));
  for (let i = 0; i < cores; i++) cpuWorkers.push(new Worker(__filename));
  if (seconds > 0) cpuTimer = setTimeout(stopCpu, seconds * 1000);
  return cores;
}

function growRam(mb) {
  // Allocate and TOUCH the memory (fill it) so the OS actually commits the
  // pages — otherwise the RSS the metrics agent reports won't move.
  mb = Math.max(1, Math.min(mb || 100, 8192)); // hard cap 8 GB for safety
  const block = Buffer.alloc(mb * 1024 * 1024);
  block.fill(1);
  ramBlocks.push(block);
  return mb;
}

function freeRam() {
  ramBlocks = [];
  if (global.gc) { try { global.gc(); } catch {} } // run node with --expose-gc to reclaim instantly
}

function status() {
  const heldMb = ramBlocks.reduce((s, b) => s + b.length, 0) / (1024 * 1024);
  return {
    app: "portma-stress-test",
    pid: process.pid,
    port: PORT,
    cores: MAX_CORES,
    cpuLoadActive: cpuWorkers.length,
    ramHeldMB: Math.round(heldMb),
    rssMB: Math.round(process.memoryUsage().rss / (1024 * 1024)),
    uptimeSec: Math.round(process.uptime()),
  };
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const q = url.searchParams;
  const json = (obj, code = 200) => {
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify(obj, null, 2));
  };

  if (req.method === "POST" && url.pathname === "/cpu") {
    const cores = startCpu(parseInt(q.get("cores")) || 1, parseInt(q.get("seconds")) || 0);
    return json({ ok: true, msg: `CPU load on ${cores} core(s)`, ...status() });
  }
  if (req.method === "POST" && url.pathname === "/cpu/stop") {
    stopCpu();
    return json({ ok: true, msg: "CPU load stopped", ...status() });
  }
  if (req.method === "POST" && url.pathname === "/ram") {
    const mb = growRam(parseInt(q.get("mb")) || 100);
    return json({ ok: true, msg: `Allocated +${mb} MB`, ...status() });
  }
  if (req.method === "POST" && url.pathname === "/ram/free") {
    freeRam();
    return json({ ok: true, msg: "RAM freed (run node --expose-gc for instant reclaim)", ...status() });
  }
  // GET / (or anything else) → status
  return json(status());
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[stress] portma-stress-test listening on :${PORT} (PID ${process.pid}, ${MAX_CORES} cores)`);
  console.log(`[stress] POST /cpu?cores=2&seconds=30  |  /cpu/stop  |  /ram?mb=500  |  /ram/free`);
});

// Clean shutdown
process.on("SIGTERM", () => { stopCpu(); process.exit(0); });
process.on("SIGINT",  () => { stopCpu(); process.exit(0); });
