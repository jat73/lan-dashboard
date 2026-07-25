# LAN Dashboard

A futuristic, dark-themed local network monitoring dashboard. Discovers devices on your LAN using ping, ARP, mDNS/Bonjour, and TCP port scanning — all wrapped in a beautiful browser UI.

## Quick Install

### Raspberry Pi / ARM Devices

```bash
# Install Docker (one-liner)
curl -sSL https://get.docker.com | sh

# Deploy LAN Dashboard
docker run -d \
  --name lan-dashboard \
  --network host \
  -v ./device_names.json:/app/device_names.json:ro \
  -v /run/arp:/run/arp:ro \
  -e TZ=Europe/Berlin \
  --restart unless-stopped \
  ghcr.io/<your-username>/lan-dashboard:latest
```

### macOS / Linux / Windows (with Docker Desktop)

```bash
docker run -d \
  --name lan-dashboard \
  --network host \
  --restart unless-stopped \
  ghcr.io/<your-username>/lan-dashboard:latest
```

### Using docker-compose.yml (Recommended)

```bash
# Clone or copy docker-compose.yml
# Edit device_names.json to match your network
docker compose up -d
```

### Build from source

```bash
git clone https://github.com/<your-username>/lan-dashboard.git
cd lan-dashboard
docker build -t lan-dashboard .
docker run -d --name lan-dashboard --network host lan-dashboard
```

## Access

Open `https://<your-pi-ip>:8443` in your browser.

Click **Advanced → Proceed to <IP>:8443** to accept the self-signed certificate.

## Configuration

### device_names.json

Bind-mount your own `device_names.json` to customize device names and types:

```json
{
  "192.168.1.1": {"name": "My Router", "device": "Router/Gateway"},
  "192.168.1.50": {"name": "MacBook Pro", "device": "MacBook"},
  "192.168.1.97": {"name": "iPhone", "device": "iPhone"}
}
```

IP addresses must match your network (default: `192.168.1.0/24`). Edit it in the Dockerfile to match your subnet.

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SUBNET` | `192.168.1` | Network prefix (e.g. `192.168.0` scans `192.168.0.0/24`) |
| `START` | `1` | First IP to scan |
| `END` | `254` | Last IP to scan |
| `PORT` | `8443` | Dashboard HTTP port |
| `TZ` | `UTC` | Timezone (for display) |

### Example: Custom Subnet

```bash
docker run -d \
  --name lan-dashboard \
  --network host \
  -e SUBNET=10.0.0 \
  ghcr.io/<your-username>/lan-dashboard:latest
```

This scans `10.0.0.1–254` instead of `192.168.1.1–254`.

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/` | Dashboard UI |
| `GET`  | `/api/scan` | Start a network scan (returns immediately) |
| `GET`  | `/api/progress` | Get scan progress (polling) |
| `GET`  | `/api/status` | Get current scan results |
| `POST` | `/api/server/stop` | Stop the server |
| `GET`  | `/api/server/status` | Check server health |

## Features

- **Network Scanning** — ICMP ping, ARP fallback, TCP port probing
- **mDNS/Bonjour** — zeroconf-based device name discovery
- **Vendor Detection** — ~200 OUI entries (TP-Link, Apple, Samsung, Dyson, Miele, ASUS, Netgear, Ubiquiti, MikroTik, Synology, etc.)
- **OS Detection** — TTL-based OS fingerprinting
- **Smart Classification** — distinguishes HomePods, Apple TVs, iPhones, iPads, Apple Watches, routers, switches, and more
- **Static Device Mapping** — override auto-detected names via `device_names.json`
- **New Device Detection** — compares against previous scan to show new devices
- **Dark Theme** — glassmorphism cards on deep navy gradient
- **Real-time Updates** — progress bar, phase labels, device count

## Troubleshooting

### Device names show as "Unknown"

Add the device IP to your `device_names.json` with the correct name and type.

### Scanning the wrong subnet

Set the `SUBNET` environment variable:

```bash
docker run -d -e SUBNET=10.0.0 --network host ...
```

### Can't access `https://<IP>:8443`

1. Ensure port 8443 is open: `docker port lan-dashboard`
2. For non-`--network host` setups: `-p 8443:8443`
3. Check the container is running: `docker ps | grep lan-dashboard`

### No devices found

1. Ensure the container has network access (`--network host` or correctly bridged)
2. Check that the SUBNET env var matches your network
3. Verify `device_names.json` is mounted correctly

## Architecture

```
┌─────────────────────────────────────┐
│          LAN Dashboard Container     │
│                                     │
│  ┌─────────────┐    ┌─────────────┐ │
│  │     Flask   │◄──►│  lan_scan   │ │
│  │   API       │    │  Engine     │ │
│  │  :8443      │    │  (Python)   │ │
│  └─────────────┘    └─────────────┘ │
│       │                    │         │
│       ▼                    ▼         │
│  HTML/CSS          ICMP + ARP       │
│  (Tailwind)       mDNS + TCP        │
└─────────────────────────────────────┘
         │          │           │
         └──────────┼───────────┘
                    │
         ┌──────────▼──────────┐
         │    Your LAN (24)     │
         │  Router | Switch     │
         │  iPhone | TV         │
         │  HomePod | NAS       │
         │  ...                 │
         └─────────────────────┘
```

## Development

See [docs/DEVELOP.md](docs/DEVELOP.md) for development setup and architecture notes.

## Publishing

See [docs/DEPLOY.md](docs/DEPLOY.md) for deployment details and release process.

## License

MIT
