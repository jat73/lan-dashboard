# Deployment Guide for LAN Dashboard

This guide covers deploying LAN Dashboard to various environments, with a focus on Raspberry Pi.

## Prerequisites

- Docker ≥ 20.10.0 (or Docker Compose v2)
- Network access to your LAN subnet

## Deploy to Raspberry Pi

### Step 1: Install Docker on Pi

```bash
# On your Raspberry Pi (one-liner)
curl -sSL https://get.docker.com | sh

# Add your user to docker group (skip if running as root)
sudo usermod -aG docker $USER

# Re-login or run: newgrp docker
```

### Step 2: Configure device_names.json (optional)

Edit `device_names.json` to include your devices with IP addresses and names:

```json
{
  "192.168.1.1": {"name": "My Router", "device": "Router/Gateway"},
  "192.168.1.10": {"name": "Netgear Extender", "device": "Wi-Fi Extender"},
  "192.168.1.50": {"name": "MacBook Pro", "device": "MacBook"},
  "192.168.1.35": {"name": "Samsung TV", "device": "Samsung Smart TV"}
}
```

### Step 3: Deploy

**Option A: docker-compose (recommended)**

```bash
# Copy the project files to your Pi (or clone)
scp -r LAN\ Dashboard/* pi@your-pi:~/lan-dashboard/

# Or on the Pi directly:
cd ~/lan-dashboard
docker compose up -d
```

**Option B: Docker run**

```bash
docker run -d \
  --name lan-dashboard \
  --network host \
  -v ./device_names.json:/app/device_names.json:ro \
  -e SUBNET=192.168.1 \
  -e TZ=Europe/Berlin \
  --restart unless-stopped \
  ghcr.io/martinkloss/lan-dashboard:latest
```

### Step 4: Access the Dashboard

From any device on the same network:

```
https://<your-pi-ip>:8443
```

Example: `https://192.168.1.3:8443`

## Deploy to Other Platforms

### macOS / Linux / Windows (any OS with Docker)

```bash
git clone https://github.com/martinkloss/lan-dashboard.git
cd lan-dashboard
docker compose up -d
```

### Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: lan-dashboard
spec:
  replicas: 1
  selector:
    matchLabels:
      app: lan-dashboard
  template:
    metadata:
      labels:
        app: lan-dashboard
    spec:
      containers:
      - name: lan-dashboard
        image: ghcr.io/martinkloss/lan-dashboard:latest
        ports:
        - containerPort: 8443
        env:
        - name: SUBNET
          value: "192.168.1"
        - name: TZ
          value: "UTC"
        volumeMounts:
        - name: device-names
          mountPath: /app/device_names.json
          subPath: device_names.json
      volumes:
      - name: device-names
        configMap:
          name: device-names-config
```

## Customize Your Deployment

### Change the scanned subnet

```bash
docker compose up -d \
  --env SUBNET=10.0.0 \
  --env START=1 \
  --env END=254
```

### Bind-mount a custom device_names.json

```bash
# Create a custom device_names.json
cat > device_names.json << 'EOF'
{
  "192.168.1.1": {"name": "FritzBox", "device": "AVM FRITZ!Box"},
  "192.168.1.50": {"name": "NAS Box", "device": "Synology NAS"}
}
EOF

# Deploy with bind mount
docker compose up -d
```

### Use with systemd (manual Docker install)

```bash
# On the Pi:
sudo systemctl enable docker
sudo systemctl start docker

# Start the dashboard on boot
docker run -d \
  --name lan-dashboard \
  --network host \
  --restart always \
  -v ./device_names.json:/app/device_names.json:ro \
  ghcr.io/martinkloss/lan-dashboard:latest
```

## Building Locally

### Build for your platform

```bash
docker build -t lan-dashboard .
```

### Build multi-arch (Docker Buildx)

```bash
docker buildx build \
  --platform linux/arm64,linux/amd64 \
  --tag ghcr.io/martinkloss/lan-dashboard:latest \
  --push \
  .
```

### Tag images for GitHub Container Registry

```bash
docker tag lan-dashboard ghcr.io/martinkloss/lan-dashboard:latest
docker push ghcr.io/martinkloss/lan-dashboard:latest
```

## Monitoring & Maintenance

### View logs

```bash
docker logs lan-dashboard -f
```

### Restart the container

```bash
docker restart lan-dashboard
```

### Update to latest version

```bash
docker compose pull && docker compose up -d
```

### Check which devices are discovered

```bash
# Query the API directly
docker exec lan-dashboard \
  curl -s https://localhost:8443/api/status | python3 -m json.tool

# Or from another device
curl -s https://<pi-ip>:8443/api/status | python3 -m json.tool
```

### Stop the container

```bash
docker stop lan-dashboard
docker rm lan-dashboard
```

## Troubleshooting

### Problem: No devices found

**Solution:**
1. Check the subnet: `docker inspect lan-dashboard | grep SUBNET`
2. Check the container's network mode: `docker inspect -f '{{.HostConfig.NetworkMode}}' lan-dashboard`
3. If using bridge mode, ensure the correct network interface is used. Prefer `--network host`.

### Problem: Can't connect via HTTPS

**Solution:**
1. Check logs: `docker logs lan-dashboard`
2. Verify port: `docker port lan-dashboard`
3. For non-`--network host`, add `-p 8443:8443`

### Problem: Stale device names

**Solution:**
1. Update `device_names.json`
2. Bind-mount with `:ro` flag
3. Restart: `docker restart lan-dashboard`

### Problem: Slow scanning

**Solution:**
- The scan uses 50 parallel threads by default. On slower machines (Pi Zero, Pi 3), reduce:
  - Set `--env SUBNET=192.168.1` and `--env START=1`, `--env END=100` for partial scanning
  - Or edit `lan_scan.py` line: `MAX_WORKERS = 50` → `MAX_WORKERS = 25`

### Problem: Docker doesn't resolve DNS names

**Solution:**
Add DNS servers to the container:
```bash
docker run ... --dns 8.8.8.8 --dns 8.8.4.4 ...
```

## Security Notes

- The container runs as a non-root user (`lanuser`) by default
- If you need ARP scanning, ensure the container has access to the ARP table:
  - Use `--network host` mode (recommended)
  - Or allow ARP in Docker: `docker run --cap-add=NET_RAW ...`
- Self-signed certificates are generated automatically on first run
- For production use, consider replacing with CA-signed certs

## Architecture Diagram

```
┌──────────────────────────────────────────────┐
│           LAN (your home network)             │
│                                               │
│  ┌────────────────┐    ┌────────────────┐    │
│  │  Raspberry Pi  │    │     Devices     │    │
│  │                │    │                  │    │
│  │  ┌──────────┐  │    │  • Router        │    │
│  │  │  Docker  │  │    │  • iPhone        │    │
│  │  │  Engine  │  │    │  • TV            │    │
│  │  │          │  │    │  • HomePod       │    │
│  │  │ ┌──────┐ │  │    │  • NAS           │    │
│  │  │ │Flask │ │  │    │  • Switch        │    │
│  │  │ │:8443 │ │────────┼──→ LAN Scan     │    │
│  │  │ └──────┘ │  │    │  • Smart Home   │    │
│  │  └──────────┘  │    │  ...            │    │
│  └────────────────┘    └────────────────┘    │
└──────────────────────────────────────────────┘
```
