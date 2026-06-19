# Portma Metrics Agent

A lightweight internal VPS health monitoring agent written in Go.
No external dependencies - single binary, run by Portma or as a local service.

The agent binds to `127.0.0.1` only and defaults to port `9732`.

## What It Tracks

| Metric | Detail |
|--------|--------|
| CPU % | Real-time usage from `/proc/stat` |
| RAM | Used / total in MiB + percent |
| Disk | Used / total in GB + percent for `/` |
| Network inbound | Total MB received + current bytes/sec |
| Network outbound | Total MB sent + current bytes/sec |
| Processes | All meaningful processes by RAM, including PID, CPU, RAM, state, read/write bytes, and Portma app match |
| Alerts | Triggered when metrics cross configured thresholds |

## Quick Start

```bash
go build -o portma-metrics .
./portma-metrics
curl http://127.0.0.1:9732/api/snapshot
```

## Custom Port

```bash
./portma-metrics --port 9733
```

## API Endpoints

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/api/snapshot` | Full current metrics as JSON |
| GET | `/api/snapshot?limit=N` | Current metrics with process list capped to `N` |
| GET | `/api/thresholds` | Current alert thresholds |
| POST | `/api/thresholds` | Update thresholds |
| GET | `/api/alerts` | Full alert history |
| GET | `/events` | SSE stream, live updates every 2 seconds |

## Threshold Config

```json
{
  "cpu_warn": 60,
  "cpu_danger": 85,
  "ram_warn": 70,
  "ram_danger": 90,
  "disk_warn": 75,
  "disk_danger": 90,
  "net_in_warn_mbps": 50,
  "net_in_danger_mbps": 100,
  "net_out_warn_mbps": 50,
  "net_out_danger_mbps": 100
}
```

## Portma Integration

Every 30 seconds the agent calls Portma's localhost-only endpoint:

```text
http://127.0.0.1:9731/api/registry/pids
```

That PID map enriches process rows with `portma_app` and `portma_name`.

## Systemd Example

```ini
[Unit]
Description=Portma Metrics Agent
After=network.target

[Service]
ExecStart=/usr/local/bin/portma-metrics --port 9732
WorkingDirectory=/usr/local/bin
Restart=always
User=root

[Install]
WantedBy=multi-user.target
```

