# MEMORY.md - LAN Dashboard Learnings

## Architecture
- Flask backend + HTML frontend with Tailwind CSS
- Async scan: frontend triggers `/api/scan`, polls `/api/progress` and `/api/status`
- Self-signed HTTPS on port 8443 (browsers require manual trust)

## Key Discoveries
- **zeroconf mDNS timeout**: 5s too short for many devices; increased to 10s
- **ARP fallback critical**: Many devices block ICMP (iPhone, HomePods); ARP table is the reliable fallback
- **Broadcast filtering**: Must explicitly filter .255 and .0 in `scan_host()` — they show up as live hosts
- **Static device mapping**: `device_names.json` overrides auto-detected names/types at startup; applied in BOTH scan paths (main + ARP fallback)
- **OUI database**: ~200 entries covers most consumer IoT; vendor field shows on cards as purple badge

## Device-Specific Notes
- **HomePods**: Intermittent ICMP; detected via ports 53+5000+62078 or mDNS `_hap`/`_airplay`/`_raop` services
- **iPhone**: Blocks ICMP entirely; relies on ARP + TCP port 62078 (iOS-RSD)
- **Router (MitraStar/TP-Link)**: Always at .1; TTL-based OS detection shows Linux
- **Apple Watch**: Low TTL (64), mDNS `_hap` → classified as "Watch"
- **Miele Coffeemaker**: OUI `00:1d:63` = "Miele"; hostname "KM5054i3"
- **Dyson Purifier**: OUI `c8:ff:77` = "Dyson"; hostname "Pure Cool Link"
- **Wallbox Charger**: OUI `dc:fe:23` = "Murata/IoT"; name from device_names.json

## Service Classification Priority
- `_hap`/`_homekit` → Apple HomePod (checked FIRST, before `_airplay`)
- `_airplay` alone → also HomePod (fallback)
- `_raop` → HomePod (AirPlay audio)
- Port 62078 (iOS-RSD) + DNS + UPnP → HomePod

## Gotchas
- `os._exit(0)` needed for clean shutdown; response must be sent before thread kills process
- Vendor OUI lookup is case-sensitive; ensure MAC addresses are lowercase
- `guess_device()` runs BEFORE `device_names.json` override — OUI/vendor info is preserved even when name is overridden
