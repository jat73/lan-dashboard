# Development Guide — LAN Dashboard

## Project Structure

```
LAN Dashboard/
├── app.py                  # Flask API + HTTPS server
├── lan_scan.py            # Core scanning engine (ping, ARP, mDNS, ports)
├── device_names.json      # Static device name/type mapping
├── requirements.txt       # Python deps
├── docker-compose.yml     # Deployment config
├── Dockerfile
├── .dockerignore
├── README.md              # User-facing documentation
├── MEMORY.md              # Developer learnings & gotchas
├── DEVELOP.md             # This file
├── static/
│   └── index.html         # Dashboard frontend (Tailwind CSS)
├── certs/                 # Self-signed SSL certs (auto-generated)
└── docs/
    ├── DEPLOY.md          # Deployment guide
    └── DEVELOP.md         # This file
```

## Local Development Setup

### 1. Install dependencies

```bash
cd "LAN Dashboard"
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Run locally

```bash
python3 app.py
# → https://localhost:8443
```

Accept the self-signed cert in your browser (Advanced → Proceed).

### 3. Run with Docker (local)

```bash
docker build -t lan-dashboard-local .
docker run -d --name lan-dashboard-local --network host lan-dashboard-local
docker compose up -d
```

## Architecture & Code Flow

### How scanning works

```
Client (browser)           Flask API                lan_scan engine
     │                        │                           │
     │  ├─ /api/scan ──────►│                           │
     │                        │  start thread ─────────►│
     │                        │                           │
     │  ◄─ scanning ────────│  [ping hosts]             │
     │                        │  [TCP port scan]          │
     │                        │  [mDNS discovery]         │
     │                        │  [ARP fallback]           │
     │                        │                           │
Poll: └─ /api/progress ─────│  ◄─ progress ─────────────│
     │                        │                           │
Poll: └─ /api/status  ──────│  ◄─ results ──────────────│
     │  ◄─ {devices, status}
```

### Classifiers (in order of priority)

1. **OUI vendor** — MAC prefix lookup (~200 entries)
2. **Service-based** — `_hap`/`_airplay`/`_raop` (HomePod, Apple TV)
3. **Port-based** — 62078 (iOS-RSD), 53+5000 (HomePod), 49152 (Apple TV)
4. **Hostname-based** — keywords in hostname (TV, Watch, Box)
5. **Static mapping** — `device_names.json` overrides for known IPs
6. **Gateway detection** — TTL-based OS + gateway IP match

### Subnet detection

- If `SUBNET` env var: scans `SUBNET.1–254`
- If not: uses `SUBNET = "192.168.1"` (default)
- Adjust `START` / `END` env vars to limit scan range

## Adding a New Vendor

### In `lan_scan.py` add to `OUI_VENDORS`:

```python
OUI_VENDORS = {
    # ...
    "xx:yy:zz": "New Vendor",  # First 3 octets
}
```

### In `device_names.json` add mapping:

```json
"192.168.1.99": {"name": "New Device", "device": "New Type"}
```

## Testing

### Manual testing

```bash
# Start the dashboard
python3 app.py &

# Start scanning
curl -X GET https://localhost:8443/api/scan

# Check progress
curl https://localhost:8443/api/progress

# Get results
curl https://localhost:8443/api/status

# Stop the server
curl -X POST https://localhost:8443/api/server/stop
```

### Docker testing

```bash
# Build and run
docker build -t test-lan-dashboard .
docker run --network host test-lan-dashboard

# Access API
docker exec test-lan-dashboard \
  curl -s https://localhost:8443/api/status | python3 -m json.tool
```

## Development Checklist

- [ ] Run `python3 app.py` and verify dashboard loads
- [ ] Trigger scan and check results: `curl -L /api/scan`
- [ ] Edit `device_names.json` and verify overrides
- [ ] Build image: `docker build -t test-lan-dashboard .`
- [ ] Run container: `docker run --network host test-lan-dashboard`
- [ ] Verify API responses: `curl /api/status`
- [ ] Test on ARM if cross-platform (QEMU or Pi directly)
- [ ] Multi-arch build: `docker buildx build --platform arm64,amd64 .`

## Common Modifications

### Change scan range (scan fewer IPs for speed)

```bash
docker run ... -e START=1 -e END=100 ...
# or edit lan_scan.py:
# START = 1
# END = 100
```

### Add custom port probes

Edit `COMMON_PORTS` in `lan_scan.py`:

```python
COMMON_PORTS = {
    22: "SSH",
    # ...
    9090: "Prometheus",  # ← new
}
```

### Customize device classification

Edit `guess_device()` — the list of keyword rules at the top of the function.

Rules are checked in order; more specific rules should come first.

## Publishing Images

### To GitHub Container Registry

```bash
# Login
docker login ghcr.io

# Tag
docker tag lan-dashboard ghcr.io/martinkloss/lan-dashboard:latest

# Push
docker push ghcr.io/martinkloss/lan-dashboard:latest

# Multi-arch
docker buildx build \
  --platform linux/arm64,linux/amd64 \
  --tag ghcr.io/martinkloss/lan-dashboard:latest \
  --push \
  .
```

### To Docker Hub

```bash
docker tag lan-dashboard martinkloss/lan-dashboard:latest
docker push martinkloss/lan-dashboard:latest
```
