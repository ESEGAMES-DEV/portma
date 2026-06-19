package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────────
//  CONFIG
// ─────────────────────────────────────────────

type Thresholds struct {
	CPUWarn        float64 `json:"cpu_warn"`
	CPUDanger      float64 `json:"cpu_danger"`
	RAMWarn        float64 `json:"ram_warn"`
	RAMDanger      float64 `json:"ram_danger"`
	DiskWarn       float64 `json:"disk_warn"`
	DiskDanger     float64 `json:"disk_danger"`
	NetInWarnMB    float64 `json:"net_in_warn_mbps"`
	NetInDangerMB  float64 `json:"net_in_danger_mbps"`
	NetOutWarnMB   float64 `json:"net_out_warn_mbps"`
	NetOutDangerMB float64 `json:"net_out_danger_mbps"`
}

var defaultThresholds = Thresholds{
	CPUWarn: 60, CPUDanger: 85,
	RAMWarn: 70, RAMDanger: 90,
	DiskWarn: 75, DiskDanger: 90,
	NetInWarnMB: 50, NetInDangerMB: 100,
	NetOutWarnMB: 50, NetOutDangerMB: 100,
}

// ─────────────────────────────────────────────
//  DATA MODELS
// ─────────────────────────────────────────────

type Process struct {
	PID        int     `json:"pid"`
	Name       string  `json:"name"`
	CPUPct     float64 `json:"cpu_pct"`
	RAMMiB     float64 `json:"ram_mib"`
	State      string  `json:"state"`
	ReadBytes  uint64  `json:"read_bytes"`
	WriteBytes uint64  `json:"write_bytes"`
	PortmaApp  bool    `json:"portma_app"`
	PortmaName string  `json:"portma_name"`
}

type NetStats struct {
	InboundMB  float64 `json:"inbound_mb"`
	OutboundMB float64 `json:"outbound_mb"`
	InboundPS  float64 `json:"inbound_bps"`  // bytes/sec
	OutboundPS float64 `json:"outbound_bps"` // bytes/sec
}

type Alert struct {
	Time    string `json:"time"`
	Level   string `json:"level"` // "warn" | "danger"
	Metric  string `json:"metric"`
	Value   string `json:"value"`
	Message string `json:"message"`
}

type Snapshot struct {
	Timestamp   string     `json:"timestamp"`
	CPUPct      float64    `json:"cpu_pct"`
	RAMUsedMiB  float64    `json:"ram_used_mib"`
	RAMTotalMiB float64    `json:"ram_total_mib"`
	RAMPct      float64    `json:"ram_pct"`
	DiskUsedGB  float64    `json:"disk_used_gb"`
	DiskTotalGB float64    `json:"disk_total_gb"`
	DiskPct     float64    `json:"disk_pct"`
	Net         NetStats   `json:"net"`
	Processes   []Process  `json:"processes"`
	Alerts      []Alert    `json:"alerts"`
	Thresholds  Thresholds `json:"thresholds"`
}

type PendingThreshold struct {
	Metric  string  `json:"metric"`
	Level   string  `json:"level"`
	Value   float64 `json:"value"`
	AppName string  `json:"appName,omitempty"`
}

type PendingThresholdResponse struct {
	Threshold  *PendingThreshold  `json:"threshold"`  // legacy single
	Thresholds []PendingThreshold `json:"thresholds"` // full queue
}

// Per-process thresholds, keyed by process name (e.g. "node", "python3").
// Zero value for a field means "not set" — that check is skipped.
type ProcThresholds struct {
	CPUWarn   float64 `json:"cpu_warn"`
	CPUDanger float64 `json:"cpu_danger"`
	RAMWarn   float64 `json:"ram_warn"`   // percent of total RAM
	RAMDanger float64 `json:"ram_danger"` // percent of total RAM
}

// ─────────────────────────────────────────────
//  STATE
// ─────────────────────────────────────────────

var (
	mu             sync.RWMutex
	currentSnap    Snapshot
	alertLog       []Alert
	thresholds     = defaultThresholds
	procThresholds = map[string]*ProcThresholds{} // process name -> thresholds
	clients        = make(map[chan []byte]bool)
	clientsMu      sync.Mutex

	// CPU tracking
	prevCPUIdle  uint64
	prevCPUTotal uint64

	// Net tracking
	prevNetIn  uint64
	prevNetOut uint64
	prevNetAt  time.Time

	portmaRegistry = map[int]string{}
	registryMu     sync.RWMutex
)

// ─────────────────────────────────────────────
//  LINUX READERS
// ─────────────────────────────────────────────

func readCPU() float64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			break
		}
		vals := make([]uint64, len(fields)-1)
		for i, s := range fields[1:] {
			vals[i], _ = strconv.ParseUint(s, 10, 64)
		}
		// user nice system idle iowait irq softirq steal
		idle := vals[3] + vals[4]
		total := uint64(0)
		for _, v := range vals {
			total += v
		}

		if prevCPUTotal == 0 {
			prevCPUIdle, prevCPUTotal = idle, total
			return 0
		}
		dIdle := idle - prevCPUIdle
		dTotal := total - prevCPUTotal
		prevCPUIdle, prevCPUTotal = idle, total

		if dTotal == 0 {
			return 0
		}
		return math.Round((1-float64(dIdle)/float64(dTotal))*10000) / 100
	}
	return 0
}

func readRAM() (usedMiB, totalMiB float64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()

	kv := make(map[string]uint64)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		if len(parts) >= 2 {
			v, _ := strconv.ParseUint(parts[1], 10, 64)
			kv[strings.TrimSuffix(parts[0], ":")] = v
		}
	}
	total := kv["MemTotal"]
	free := kv["MemFree"]
	buffers := kv["Buffers"]
	cached := kv["Cached"]
	sReclaimable := kv["SReclaimable"]

	used := total - free - buffers - cached - sReclaimable
	totalMiB = float64(total) / 1024
	usedMiB = float64(used) / 1024
	return
}

func readDisk() (usedGB, totalGB float64) {
	// read /proc/mounts and sum unique devices on /
	// Simple approach: use /proc/diskstats indirectly via statfs syscall workaround
	// We'll parse df-style from /proc/mounts + read via os.Stat
	// Most portable: read /sys/block or just check root partition via statvfs
	// Go stdlib has syscall.Statfs
	var stat syscallStatfs
	if err := statfs("/", &stat); err == nil {
		total := float64(stat.Blocks) * float64(stat.Bsize)
		avail := float64(stat.Bavail) * float64(stat.Bsize)
		used := total - avail
		totalGB = total / 1e9
		usedGB = used / 1e9
	}
	return
}

func readNet() (inBytes, outBytes uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		// skip loopback
		if iface == "lo" {
			continue
		}

		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		inBytes += rx
		outBytes += tx
	}
	return
}

func refreshPortmaRegistry() {
	resp, err := http.Get("http://127.0.0.1:9731/api/registry/pids")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var result map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return
	}

	registryMu.Lock()
	defer registryMu.Unlock()
	portmaRegistry = make(map[int]string)
	for pidStr, name := range result {
		if pid, err := strconv.Atoi(pidStr); err == nil {
			portmaRegistry[pid] = name
		}
	}
}

func pollPendingThreshold() {
	resp, err := http.Get("http://127.0.0.1:9731/api/metrics/thresholds/pending")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}

	var result PendingThresholdResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return
	}
	applied := false
	if len(result.Thresholds) > 0 {
		// New queue format — apply everything
		for _, t := range result.Thresholds {
			applyPendingThreshold(t)
			applied = true
		}
	} else if result.Threshold != nil {
		applyPendingThreshold(*result.Threshold)
		applied = true
	}
	if applied {
		saveThresholds()
	}
}

func applyPendingThreshold(p PendingThreshold) {
	metric := strings.ToLower(p.Metric)
	level := strings.ToLower(p.Level)
	if p.Value < 0 || (level != "warn" && level != "danger") {
		return
	}

	mu.Lock()
	defer mu.Unlock()

	// Per-process threshold — keyed by process name
	if p.AppName != "" {
		name := strings.ToLower(p.AppName)
		pt := procThresholds[name]
		if pt == nil {
			pt = &ProcThresholds{}
			procThresholds[name] = pt
		}
		switch metric {
		case "cpu":
			if level == "warn" {
				pt.CPUWarn = p.Value
			} else {
				pt.CPUDanger = p.Value
			}
		case "ram":
			if level == "warn" {
				pt.RAMWarn = p.Value
			} else {
				pt.RAMDanger = p.Value
			}
		}
		log.Printf("[thresholds] process %s: %s %s = %.1f", name, metric, level, p.Value)
		return
	}

	switch metric {
	case "cpu":
		if level == "warn" {
			thresholds.CPUWarn = p.Value
		} else {
			thresholds.CPUDanger = p.Value
		}
	case "ram":
		if level == "warn" {
			thresholds.RAMWarn = p.Value
		} else {
			thresholds.RAMDanger = p.Value
		}
	case "disk":
		if level == "warn" {
			thresholds.DiskWarn = p.Value
		} else {
			thresholds.DiskDanger = p.Value
		}
	case "net_in":
		if level == "warn" {
			thresholds.NetInWarnMB = p.Value
		} else {
			thresholds.NetInDangerMB = p.Value
		}
	case "net_out":
		if level == "warn" {
			thresholds.NetOutWarnMB = p.Value
		} else {
			thresholds.NetOutDangerMB = p.Value
		}
	}
	log.Printf("[thresholds] global: %s %s = %.1f", metric, level, p.Value)
}

// ─────────────────────────────────────────────
//  THRESHOLD PERSISTENCE — survive agent restarts
// ─────────────────────────────────────────────

type persistedThresholds struct {
	Global    Thresholds                 `json:"global"`
	Processes map[string]*ProcThresholds `json:"processes"`
}

func thresholdsFilePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".portman", "metrics-thresholds.json")
}

func saveThresholds() {
	path := thresholdsFilePath()
	if path == "" {
		return
	}
	mu.RLock()
	data, err := json.MarshalIndent(persistedThresholds{Global: thresholds, Processes: procThresholds}, "", "  ")
	mu.RUnlock()
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, data, 0o600)
}

func loadThresholds() {
	path := thresholdsFilePath()
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var p persistedThresholds
	if err := json.Unmarshal(data, &p); err != nil {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if p.Global != (Thresholds{}) {
		thresholds = p.Global
	}
	if p.Processes != nil {
		procThresholds = p.Processes
	}
	log.Printf("[thresholds] loaded from %s", path)
}

func readProcesses() []Process {
	entries, err := filepath.Glob("/proc/[0-9]*/stat")
	if err != nil {
		return nil
	}

	pageSize := float64(os.Getpagesize())
	var procs []Process

	for _, path := range entries {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		line := string(data)
		// Extract name between first ( and last )
		nameStart := strings.Index(line, "(")
		nameEnd := strings.LastIndex(line, ")")
		if nameStart < 0 || nameEnd < 0 {
			continue
		}
		name := line[nameStart+1 : nameEnd]

		rest := strings.Fields(line[nameEnd+2:])
		if len(rest) < 20 {
			continue
		}

		pidStr := strings.Fields(line[:nameStart])
		if len(pidStr) == 0 {
			continue
		}
		pid, _ := strconv.Atoi(pidStr[0])

		state := rest[0]
		utime, _ := strconv.ParseUint(rest[11], 10, 64)
		stime, _ := strconv.ParseUint(rest[12], 10, 64)
		rss, _ := strconv.ParseUint(rest[21], 10, 64)

		cpuTicks := utime + stime
		ramMiB := float64(rss) * pageSize / (1024 * 1024)

		// CPU % approximation (ticks / total * 100)
		cpuPct := 0.0
		if prevCPUTotal > 0 {
			cpuPct = math.Round(float64(cpuTicks)/float64(prevCPUTotal)*100*100) / 100
		}

		stateName := map[string]string{
			"R": "running", "S": "sleeping", "D": "waiting",
			"Z": "zombie", "T": "stopped", "I": "idle",
		}[state]
		if stateName == "" {
			stateName = state
		}

		if ramMiB > 0.1 || cpuPct > 0 {
			ioPath := fmt.Sprintf("/proc/%d/io", pid)
			ioData, err := os.ReadFile(ioPath)
			var readBytes, writeBytes uint64
			if err == nil {
				for _, line := range strings.Split(string(ioData), "\n") {
					parts := strings.Fields(line)
					if len(parts) == 2 {
						switch parts[0] {
						case "read_bytes:":
							readBytes, _ = strconv.ParseUint(parts[1], 10, 64)
						case "write_bytes:":
							writeBytes, _ = strconv.ParseUint(parts[1], 10, 64)
						}
					}
				}
			}

			proc := Process{
				PID: pid, Name: name,
				CPUPct: cpuPct, RAMMiB: math.Round(ramMiB*100) / 100,
				State:     stateName,
				ReadBytes: readBytes, WriteBytes: writeBytes,
			}

			registryMu.RLock()
			if appName, ok := portmaRegistry[pid]; ok {
				proc.PortmaApp = true
				proc.PortmaName = appName
			}
			registryMu.RUnlock()

			procs = append(procs, proc)
		}
	}

	sort.Slice(procs, func(i, j int) bool {
		return procs[i].RAMMiB > procs[j].RAMMiB
	})
	// No hardcoded limit - return all meaningful processes.
	// Caller can request a limit via query param ?limit=N.
	return procs
}

// ─────────────────────────────────────────────
//  ALERT ENGINE
// ─────────────────────────────────────────────

func checkThreshold(metric string, value float64, warn, danger float64, unit string) *Alert {
	level := ""
	if value >= danger {
		level = "danger"
	} else if value >= warn {
		level = "warn"
	}
	if level == "" {
		return nil
	}

	return &Alert{
		Time:   time.Now().Format("15:04:05"),
		Level:  level,
		Metric: metric,
		Value:  fmt.Sprintf("%.1f%s", value, unit),
		Message: fmt.Sprintf("%s is at %.1f%s (threshold: warn=%.0f%s danger=%.0f%s)",
			metric, value, unit, warn, unit, danger, unit),
	}
}

func evaluateAlerts(snap *Snapshot) {
	mu.Lock()
	defer mu.Unlock()

	t := thresholds
	netInMBps := snap.Net.InboundPS / (1024 * 1024)
	netOutMBps := snap.Net.OutboundPS / (1024 * 1024)
	candidates := []*Alert{
		checkThreshold("CPU", snap.CPUPct, t.CPUWarn, t.CPUDanger, "%"),
		checkThreshold("RAM", snap.RAMPct, t.RAMWarn, t.RAMDanger, "%"),
		checkThreshold("Disk", snap.DiskPct, t.DiskWarn, t.DiskDanger, "%"),
		checkThreshold("NetIn", netInMBps, t.NetInWarnMB, t.NetInDangerMB, " MB/s"),
		checkThreshold("NetOut", netOutMBps, t.NetOutWarnMB, t.NetOutDangerMB, " MB/s"),
	}

	// Per-process thresholds — match by lowercase process name
	if len(procThresholds) > 0 && snap.RAMTotalMiB > 0 {
		for _, proc := range snap.Processes {
			pt := procThresholds[strings.ToLower(proc.Name)]
			if pt == nil {
				continue
			}
			if pt.CPUWarn > 0 || pt.CPUDanger > 0 {
				warn, danger := pt.CPUWarn, pt.CPUDanger
				if warn == 0 {
					warn = danger // only danger set
				}
				if danger == 0 {
					danger = 101 // only warn set — never reach danger
				}
				candidates = append(candidates, checkThreshold(proc.Name+" CPU", proc.CPUPct, warn, danger, "%"))
			}
			if pt.RAMWarn > 0 || pt.RAMDanger > 0 {
				ramPct := proc.RAMMiB / snap.RAMTotalMiB * 100
				warn, danger := pt.RAMWarn, pt.RAMDanger
				if warn == 0 {
					warn = danger
				}
				if danger == 0 {
					danger = 101
				}
				candidates = append(candidates, checkThreshold(proc.Name+" RAM", ramPct, warn, danger, "%"))
			}
		}
	}

	for _, a := range candidates {
		if a == nil {
			continue
		}
		// dedupe: only add if last alert for this metric has different level
		isDupe := false
		for i := len(alertLog) - 1; i >= 0; i-- {
			if alertLog[i].Metric == a.Metric {
				if alertLog[i].Level == a.Level {
					isDupe = true
				}
				break
			}
		}
		if !isDupe {
			alertLog = append(alertLog, *a)
			if len(alertLog) > 100 {
				alertLog = alertLog[len(alertLog)-100:]
			}
		}
	}

	// Last 10 for snapshot
	start := 0
	if len(alertLog) > 10 {
		start = len(alertLog) - 10
	}
	snap.Alerts = alertLog[start:]
}

// ─────────────────────────────────────────────
//  COLLECT LOOP
// ─────────────────────────────────────────────

func collect() {
	var lastRegistryRefresh time.Time
	var lastThresholdPoll time.Time
	for {
		if time.Since(lastRegistryRefresh) >= 30*time.Second {
			refreshPortmaRegistry()
			lastRegistryRefresh = time.Now()
		}
		if time.Since(lastThresholdPoll) >= 5*time.Second {
			pollPendingThreshold()
			lastThresholdPoll = time.Now()
		}

		mu.RLock()
		activeThresholds := thresholds
		mu.RUnlock()
		snap := Snapshot{
			Timestamp:  time.Now().Format(time.RFC3339),
			Thresholds: activeThresholds,
		}

		snap.CPUPct = readCPU()

		snap.RAMUsedMiB, snap.RAMTotalMiB = readRAM()
		if snap.RAMTotalMiB > 0 {
			snap.RAMPct = math.Round(snap.RAMUsedMiB/snap.RAMTotalMiB*10000) / 100
		}

		snap.DiskUsedGB, snap.DiskTotalGB = readDisk()
		if snap.DiskTotalGB > 0 {
			snap.DiskPct = math.Round(snap.DiskUsedGB/snap.DiskTotalGB*10000) / 100
		}

		inB, outB := readNet()
		now := time.Now()
		elapsed := now.Sub(prevNetAt).Seconds()
		if elapsed > 0 && prevNetIn > 0 {
			snap.Net.InboundPS = float64(inB-prevNetIn) / elapsed
			snap.Net.OutboundPS = float64(outB-prevNetOut) / elapsed
		}
		snap.Net.InboundMB = float64(inB) / 1e6
		snap.Net.OutboundMB = float64(outB) / 1e6
		prevNetIn, prevNetOut, prevNetAt = inB, outB, now

		snap.Processes = readProcesses()

		evaluateAlerts(&snap)

		mu.Lock()
		currentSnap = snap
		mu.Unlock()

		broadcast(snap)
		time.Sleep(2 * time.Second)
	}
}

// ─────────────────────────────────────────────
//  SSE BROADCAST
// ─────────────────────────────────────────────

func broadcast(snap Snapshot) {
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}

	msg := append([]byte("data: "), data...)
	msg = append(msg, '\n', '\n')

	clientsMu.Lock()
	defer clientsMu.Unlock()
	for ch := range clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

func sseHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	ch := make(chan []byte, 8)
	clientsMu.Lock()
	clients[ch] = true
	clientsMu.Unlock()

	defer func() {
		clientsMu.Lock()
		delete(clients, ch)
		clientsMu.Unlock()
	}()

	// Send current snapshot immediately
	mu.RLock()
	data, _ := json.Marshal(currentSnap)
	mu.RUnlock()
	fmt.Fprintf(w, "data: %s\n\n", data)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	for {
		select {
		case msg := <-ch:
			w.Write(msg)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case <-r.Context().Done():
			return
		}
	}
}

// ─────────────────────────────────────────────
//  API ROUTES
// ─────────────────────────────────────────────

func snapshotHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	mu.RLock()
	snap := currentSnap
	mu.RUnlock()

	limitStr := r.URL.Query().Get("limit")
	limit, _ := strconv.Atoi(limitStr)
	if limit > 0 && len(snap.Processes) > limit {
		snap.Processes = snap.Processes[:limit]
	}

	json.NewEncoder(w).Encode(snap)
}

func thresholdsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	if r.Method == http.MethodPost {
		var t Thresholds
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		if t.NetInWarnMB == 0 {
			t.NetInWarnMB = thresholds.NetInWarnMB
		}
		if t.NetInDangerMB == 0 {
			t.NetInDangerMB = thresholds.NetInDangerMB
		}
		if t.NetOutWarnMB == 0 {
			t.NetOutWarnMB = thresholds.NetOutWarnMB
		}
		if t.NetOutDangerMB == 0 {
			t.NetOutDangerMB = thresholds.NetOutDangerMB
		}
		thresholds = t
		mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
		return
	}

	mu.RLock()
	json.NewEncoder(w).Encode(thresholds)
	mu.RUnlock()
}

func alertsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	mu.RLock()
	json.NewEncoder(w).Encode(alertLog)
	mu.RUnlock()
}

// ─────────────────────────────────────────────
//  MAIN
// ─────────────────────────────────────────────

func main() {
	port := flag.String("port", "9732", "internal localhost port")
	flag.Parse()

	loadThresholds() // restore saved thresholds (global + per-process)
	go collect()

	http.HandleFunc("/api/snapshot", snapshotHandler)
	http.HandleFunc("/api/thresholds", thresholdsHandler)
	http.HandleFunc("/api/alerts", alertsHandler)
	http.HandleFunc("/events", sseHandler)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"service":"portma-metrics"}`))
	})

	addr := "127.0.0.1:" + *port
	log.Printf("portma metrics-agent running -> http://%s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
