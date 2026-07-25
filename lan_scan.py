#!/usr/bin/env python3
"""
LAN Scanner — finds active devices on 192.168.1.0/24
Pings each host, resolves hostnames, and checks for HTTP/HTTPS web UIs.
Run with: python3 lan_scan.py
"""

import socket
import subprocess
import concurrent.futures
import urllib.request
import urllib.error
import ssl
import re
import sys
import os
import json
import struct
import time
import uuid
import json
from datetime import datetime
from zeroconf import ServiceBrowser, Zeroconf

SUBNET = "192.168.1"
START   = 1
END     = 255
PING_TIMEOUT  = 1      # seconds per ping
HTTP_TIMEOUT  = 3      # seconds per HTTP(S) check
MAX_WORKERS   = 50     # parallel threads

# Suppress SSL verification for self-signed router certs
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

# ── static device name mapping (from router DHCP list) ────────────────────────

def load_device_names() -> dict:
    """Load device names/types from device_names.json if it exists."""
    try:
        with open(os.path.join(os.path.dirname(__file__), "device_names.json"), "r") as f:
            return json.load(f)
    except Exception:
        return {}

DEVICE_NAMES = load_device_names()

# ── scan progress tracking ────────────────────────────────────────────────────

scan_progress = {
    "total": 0,
    "completed": 0,
    "phase": "idle",      # idle, pinging, enriching, complete
    "message": "",
}

def update_progress(phase: str, completed: int = 0, total: int = 0, message: str = ""):
    scan_progress["phase"] = phase
    if completed > 0:
        scan_progress["completed"] = completed
    if total > 0:
        scan_progress["total"] = total
    if message:
        scan_progress["message"] = message


# ── helpers ───────────────────────────────────────────────────────────────────

def ping(ip: str) -> bool:
    """Return True if host responds to a single ICMP ping."""
    result = subprocess.run(
        ["ping", "-c", "1", "-W", str(PING_TIMEOUT), ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def get_default_gateway() -> str:
    """Return the default gateway IP, or empty string."""
    try:
        r = subprocess.run(["route", "-n", "get", "default"],
                           capture_output=True, text=True, timeout=3)
        for line in r.stdout.splitlines():
            if "gateway:" in line:
                return line.split("gateway:")[1].strip()
    except Exception:
        pass
    return ""


def reverse_dns(ip: str) -> str:
    """Try a reverse-DNS lookup; return hostname or empty string."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def get_mac(ip: str) -> str:
    """
    Read the MAC address for ip from the system ARP cache.
    Assumes the host was just pinged (so the entry is populated).
    Returns a normalized 'aa:bb:cc:dd:ee:ff' string or empty.
    """
    try:
        out = subprocess.run(
            ["arp", "-n", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        ).stdout
    except Exception:
        return ""

    m = re.search(r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", out)
    if not m:
        return ""
    # normalize each octet to two lowercase hex digits
    octets = [o.zfill(2).lower() for o in m.group(1).split(":")]
    return ":".join(octets)


def get_arp_hosts(subnet: str = SUBNET) -> set[str]:
    """Return set of IPs from the ARP table that have valid (non-incomplete) MACs."""
    hosts = set()
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3).stdout
        for line in out.split("\n"):
            if subnet not in line:
                continue
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", line)
            if m:
                ip = m.group(1)
                mac = m.group(2)
                if mac != "(incomplete)" and mac != "ff:ff:ff:ff:ff:ff":
                    hosts.add(ip)
    except Exception:
        pass
    return hosts


# OUI prefixes (first 3 octets) → vendor. Curated for common networking gear.
# A switch usually announces its manufacturer here even with no web UI.
OUI_VENDORS = {
    # TP-Link (TP-LINK TECHNOLOGIES CO.,LTD.)
    "00:31:92": "TP-Link", "50:c7:bf": "TP-Link", "98:da:c4": "TP-Link",
    "60:32:b1": "TP-Link", "a4:2b:b0": "TP-Link", "ac:84:c6": "TP-Link",
    "f4:f2:6d": "TP-Link", "54:af:97": "TP-Link",
    # TP-Link Systems Inc. (newer OUI range)
    "a8:29:48": "TP-Link", "3c:6a:d2": "TP-Link", "5c:a6:e6": "TP-Link",
    "74:fe:ce": "TP-Link", "9c:53:22": "TP-Link", "b4:b0:24": "TP-Link",
    "d8:44:89": "TP-Link", "f0:09:0d": "TP-Link", "20:23:51": "TP-Link",
    "34:60:f9": "TP-Link", "3c:52:a1": "TP-Link", "5c:e9:31": "TP-Link",
    "60:83:e7": "TP-Link", "60:a4:b7": "TP-Link", "7c:c2:c6": "TP-Link",
    # MitraStar (TP-Link OEM for routers/gateways)
    "44:3b:14": "MitraStar/TP-Link",
    # AVM FRITZ!
    "00:04:0e": "AVM", "08:96:d7": "AVM", "34:31:c4": "AVM", "c0:25:e9": "AVM",
    # ASUS
    "00:1a:92": "ASUS", "04:d4:c4": "ASUS", "08:60:6e": "ASUS",
    # Netgear
    "00:09:5b": "Netgear", "00:14:6c": "Netgear", "20:e5:2a": "Netgear",
    "9c:d3:6d": "Netgear", "a0:40:a0": "Netgear", "b0:7f:b9": "Netgear",
    "c8:9e:43": "Netgear",
    # Zyxel
    "00:13:49": "Zyxel", "5c:6a:80": "Zyxel", "b0:b2:dc": "Zyxel",
    # D-Link
    "00:1b:11": "D-Link", "00:24:01": "D-Link", "1c:bd:b9": "D-Link",
    "c8:be:19": "D-Link",
    # Cisco / Linksys
    "00:1a:a1": "Cisco", "00:25:45": "Cisco", "00:0c:29": "VMware",
    "00:21:29": "Linksys", "48:f8:b3": "Linksys",
    # Ubiquiti
    "00:15:6d": "Ubiquiti", "24:5a:4c": "Ubiquiti", "74:83:c2": "Ubiquiti",
    "fc:ec:da": "Ubiquiti", "78:8a:20": "Ubiquiti",
    # MikroTik
    "00:0c:42": "MikroTik", "08:55:31": "MikroTik", "48:8f:5a": "MikroTik",
    "dc:2c:6e": "MikroTik", "e4:8d:8c": "MikroTik",
    # Aruba / HPE
    "00:1a:1e": "Aruba", "20:4c:03": "Aruba", "94:b4:0f": "Aruba",
    # Trendnet / Tenda / Netonix
    "00:14:d1": "TRENDnet", "c8:3a:35": "Tenda", "04:bf:6d": "Tenda",
    # Murata (WiFi/BT modules used in IoT devices)
    "dc:fe:23": "Murata/IoT",
    # Miele
    "00:1d:63": "Miele",
    # Dyson
    "44:6f:f8": "Dyson", "c0:af:f2": "Dyson", "c8:ff:77": "Dyson",
    # Humax
    "90:d0:92": "Humax",
    # Wallbox (EV chargers)
    "dc:fe:23": "Wallbox/IoT",
    # Samsung (Tizen TVs)
    "d4:9d:c0": "Samsung",
}


def mac_vendor(mac: str) -> str:
    """Map a MAC's OUI prefix to a known vendor, or empty string."""
    if not mac:
        return ""
    vendor = OUI_VENDORS.get(mac[:8], "")
    if vendor:
        return vendor
    # Detect Apple randomized MACs (locally administered, specific first-octet patterns)
    try:
        first = int(mac.split(":")[0], 16)
        if first & 0x02:  # locally administered bit
            # Apple uses specific patterns for randomized MACs
            apple_prefixes = {
                0x02, 0x06, 0x0a, 0x0e,
                0x22, 0x26, 0x2a, 0x2e,
                0x42, 0x46, 0x4a, 0x4e,
                0x62, 0x66, 0x6a, 0x6e,
                0x82, 0x86, 0x8a, 0x8e,
                0xa2, 0xa6, 0xaa, 0xae,
                0xc2, 0xc6, 0xca, 0xce,
                0xe2, 0xe6, 0xea, 0xee,
            }
            if first in apple_prefixes:
                return "Apple"
    except Exception:
        pass
    return ""


# ── TP-Link Easy Smart switch discovery ───────────────────────────────────────

TP_DISCOVERY_PORT = 29808
TP_RESPONSE_PORT  = 29809
TP_HEADER_FMT     = "!bb6s6shihhhhi"
TP_PACKET_END     = b"\xff\xff\x00\x00"

_TP_KEY = [
    191, 155, 227, 202, 99, 162, 79, 104, 49, 18, 190, 164, 30, 76, 189, 131,
    23, 52, 86, 106, 207, 125, 126, 169, 196, 28, 172, 58, 188, 132, 160, 3,
    36, 120, 144, 168, 12, 231, 116, 44, 41, 97, 108, 213, 42, 198, 32, 148,
    218, 107, 247, 112, 204, 14, 66, 68, 91, 224, 206, 235, 33, 130, 203, 178,
    1, 134, 199, 78, 249, 123, 7, 145, 73, 208, 209, 100, 74, 115, 72, 118, 8,
    22, 243, 147, 64, 96, 5, 87, 60, 113, 233, 152, 31, 219, 143, 174, 232,
    153, 245, 158, 254, 70, 170, 75, 77, 215, 211, 59, 71, 133, 214, 157, 151,
    6, 46, 81, 94, 136, 166, 210, 4, 43, 241, 29, 223, 176, 67, 63, 186, 137,
    129, 40, 248, 255, 55, 15, 62, 183, 222, 105, 236, 197, 127, 54, 179, 194,
    229, 185, 37, 90, 237, 184, 25, 156, 173, 26, 187, 220, 2, 225, 0, 240, 50,
    251, 212, 253, 167, 17, 193, 205, 177, 21, 181, 246, 82, 226, 38, 101, 163,
    182, 242, 92, 20, 11, 95, 13, 230, 16, 121, 124, 109, 195, 117, 39, 98,
    239, 84, 56, 139, 161, 47, 201, 51, 135, 250, 10, 19, 150, 45, 111, 27, 24,
    142, 80, 85, 83, 234, 138, 216, 57, 93, 65, 154, 141, 122, 34, 140, 128,
    238, 88, 89, 9, 146, 171, 149, 53, 102, 61, 114, 69, 217, 175, 103, 228,
    35, 180, 252, 200, 192, 165, 159, 221, 244, 110, 119, 48,
]


def _tp_crypt(data: bytes) -> bytes:
    """RC4-style stream cipher used by Easy Smart switches (encode == decode)."""
    s = list(_TP_KEY)
    out = bytearray(data)
    j = 0
    for k in range(len(out)):
        i = (k + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out[k] ^= s[(s[i] + s[j]) % 256]
    return bytes(out)


def _tp_host_mac() -> bytes:
    """This host's MAC as 6 bytes (echoed back by the switch; value unimportant)."""
    return uuid.getnode().to_bytes(6, "big")


def _tp_parse(packet: bytes) -> dict | None:
    """Decrypt + parse a switch reply into a dict, or None if not a valid reply."""
    if len(packet) < 36:
        return None
    raw = _tp_crypt(packet)
    if TP_PACKET_END not in raw:
        return None

    payload = raw[32:]
    fields = {}
    while len(payload) > 4:
        dtype, dlen = struct.unpack("!hh", payload[0:4])
        if dtype == -1:
            break
        fields[dtype] = payload[4:4 + dlen]
        payload = payload[4 + dlen:]

    def as_str(v):
        return v.split(b"\x00", 1)[0].decode("ascii", "ignore")

    info = {}
    if 1 in fields:  info["model"]    = as_str(fields[1])
    if 2 in fields:  info["hostname"] = as_str(fields[2])
    if 3 in fields and len(fields[3]) == 6:
        info["mac"] = ":".join("%02x" % b for b in fields[3])
    if 4 in fields and len(fields[4]) == 4:
        info["ip"] = ".".join(str(b) for b in fields[4])
    if 7 in fields:  info["firmware"] = as_str(fields[7])
    if 10 in fields and fields[10]:
        info["ports"] = int.from_bytes(fields[10], "big")
    return info if info else None


def discover_tplink_switches(timeout: float = 2.0) -> list:
    """
    Broadcast an Easy Smart discovery probe and collect switch replies.
    Finds switches even on a different subnet (it's a Layer-2 broadcast).
    """
    header = struct.pack(
        TP_HEADER_FMT,
        1, 0, b"\x00" * 6, _tp_host_mac(), 1, 0,
        32 + len(TP_PACKET_END), 0, 0, 0, 0,
    )
    probe = _tp_crypt(header + TP_PACKET_END)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.bind(("", TP_RESPONSE_PORT))
    except OSError:
        sock.close()
        return []

    found, seen = [], set()
    try:
        sock.sendto(probe, ("255.255.255.255", TP_DISCOVERY_PORT))
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, _ = sock.recvfrom(2048)
            except socket.timeout:
                break
            if data == probe:
                continue
            info = _tp_parse(data)
            if info and info.get("mac") not in seen:
                seen.add(info.get("mac"))
                found.append(info)
    finally:
        sock.close()
    return found


def check_web(ip: str) -> dict:
    """
    Try HTTPS then HTTP on port 80/443.
    Returns dict with keys: https, http, title, server, redirect_url
    """
    result = {"https": False, "http": False, "title": "", "server": "", "redirect_url": ""}

    for scheme, port, ctx in [
        ("https", 443, SSL_CTX),
        ("http",  80,  None),
    ]:
        url = f"{scheme}://{ip}"
        req = urllib.request.Request(url, headers={"User-Agent": "LAN-Scanner/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=ctx) as resp:
                result[scheme] = True
                result["server"] = resp.headers.get("Server", "")
                body = resp.read(8192).decode("utf-8", errors="ignore")
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    result["title"] = m.group(1).strip()[:80]
                break
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                result[scheme] = True
                result["redirect_url"] = e.headers.get("Location", "")
                result["server"] = e.headers.get("Server", "")
                break
        except Exception:
            pass

    return result


# ── enhanced device discovery ─────────────────────────────────────────────────

COMMON_PORTS = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 110: "POP3",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 548: "AFP", 631: "IPP/CUPS", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3389: "RDP", 5060: "SIP", 5353: "mDNS",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9100: "Printer", 5000: "UPnP",
    62078: "iOS-RSD",
}

PORT_TIMEOUT = 0.5  # seconds per port check


def scan_ports(ip: str) -> list[dict]:
    """Check common ports on a host and return list of open ports with service names."""
    open_ports = []
    for port, service in COMMON_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(PORT_TIMEOUT)
            result = sock.connect_ex((ip, port))
            if result == 0:
                banner = ""
                try:
                    sock.settimeout(0.3)
                    sock.send(b"\r\n")
                    banner = sock.recv(256).decode("utf-8", errors="ignore").strip()[:100]
                except Exception:
                    pass
                open_ports.append({"port": port, "service": service, "banner": banner})
            sock.close()
        except Exception:
            pass
    return open_ports


def detect_os_by_ttl(ip: str) -> str:
    """Estimate OS family from ICMP TTL value."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        m = re.search(r"time[=<](\d+)", result.stdout)
        if m:
            ttl = int(m.group(1))
        else:
            return ""
        # TTL buckets
        if ttl <= 64:
            return "Linux/macOS/Unix"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Network Device (Cisco/Juniper)"
        return ""
    except Exception:
        return ""


def guess_os_from_services(open_ports: list[dict], banner: str = "") -> str:
    """Guess OS based on detected services and banners."""
    port_set = {p["port"] for p in open_ports}
    banners = " ".join(p.get("banner", "") for p in open_ports).lower()

    if 445 in port_set or 139 in port_set:
        if "samba" in banners or "windows" in banners:
            return "Windows/Samba"
        return "Linux/Samba"
    if 548 in port_set:
        return "macOS"
    if 22 in port_set:
        if "openssh" in banners:
            return "Linux/Unix"
        return "Linux/Unix (SSH)"
    if 631 in port_set:
        return "Linux/macOS (CUPS)"
    if 5060 in port_set:
        return "VoIP Device"
    return ""


def enrich_device_info(info: dict) -> dict:
    """Add port scan, OS detection, and richer metadata to a device."""
    ip = info["ip"]

    # OUI-based TP-Link switch classification (fast, no HTTP needed)
    if info.get("vendor", "").startswith("TP-Link") and info["device"] in ("Unknown", ""):
        info["device"] = "TP-Link Switch"
        info["is_switch"] = True

    # Murata/IoT vendor = likely EV charger or smart home device
    if info.get("vendor", "").startswith("Murata") and info["device"] in ("Unknown", ""):
        info["device"] = "IoT Device (Charger/Smart Home)"

    # Miele/Dyson/Humax/Samsung IoT classification
    if info.get("vendor", "") == "Miele" and info["device"] in ("Unknown", ""):
        info["device"] = "Miele Appliance"
    if info.get("vendor", "") == "Dyson" and info["device"] in ("Unknown", ""):
        info["device"] = "Dyson Air Purifier"
    if info.get("vendor", "") == "Humax" and info["device"] in ("Unknown", ""):
        info["device"] = "Humax Set-Top Box"
    if info.get("vendor", "") == "Samsung" and info["device"] in ("Unknown", ""):
        info["device"] = "Samsung Smart TV"
    if info.get("vendor", "").startswith("Wallbox") and info["device"] in ("Unknown", ""):
        info["device"] = "Wallbox EV Charger"

    # Port scan
    open_ports = scan_ports(ip)
    info["open_ports"] = open_ports
    info["services"] = [f"{p['service']}:{p['port']}" for p in open_ports]

    # Check for AirTunes/Apple banners in port scan results
    for p in open_ports:
        banner = p.get("banner", "").lower()
        if "airtunes" in banner or "airplay" in banner or "apple" in banner:
            if info["device"] in ("Unknown", ""):
                info["device"] = "Apple HomePod"
            break

    # OS detection from TTL
    if not info.get("os_guess"):
        info["os_guess"] = detect_os_by_ttl(ip)

    # OS detection from services
    os_from_svc = guess_os_from_services(open_ports, info.get("server", ""))
    if os_from_svc and not info.get("os_guess"):
        info["os_guess"] = os_from_svc

    # Device type refinement based on open ports (only if still Unknown)
    if info["device"] == "Unknown":
        port_set = {p["port"] for p in open_ports}
        if 631 in port_set or 9100 in port_set:
            info["device"] = "Printer"
        elif 5060 in port_set:
            info["device"] = "VoIP Phone"
        elif 548 in port_set:
            info["device"] = "Apple Device (AFP)"
        elif 445 in port_set or 139 in port_set:
            info["device"] = "File Server/PC"
        elif open_ports and len(open_ports) >= 5:
            info["device"] = "Server"

    return info


def guess_device(hostname: str, server: str, title: str, vendor: str = "", services: list = None) -> str:
    """Heuristic device-type guess from hostname/server/title/MAC-vendor/services."""
    combined = " ".join([hostname, server, title, vendor]).lower()
    svc_list = [s.split(":")[0].lower() for s in (services or [])]

    rules = [
        (["router/gateway", "default gateway"], "Router/Gateway"),
        (["switch", "gs1", "gs3", "gs5", "gs7", "gs9", "tl-sg",
          "tl-sl", "netonix", "edgeswitch", "powerconnect"], "Network Switch"),
        (["access point", "accesspoint", "wap", "unifi-ap", "wifi-ap"], "Wi-Fi Access Point"),
        (["repeater", "extender", "range ext", "re200", "re300", "re450", "re650", "ext", "eax"], "Wi-Fi Extender/Repeater"),
        (["asus"], "ASUS Router/Extender"),
        (["zyxel"], "Zyxel Switch/Router"),
        (["trendnet"], "TRENDnet Switch"),
        (["tenda"], "Tenda Device"),
        (["d-link", "dlink"], "D-Link Switch/Router"),
        (["tp-link", "tplink"], "TP-Link Switch/Router"),
        (["netgear"], "Netgear Device"),
        (["fritzbox", "fritz!box"], "AVM FRITZ!Box"),
        (["ubiquiti", "unifi", "edgeos"], "Ubiquiti Device"),
        (["mikrotik", "routeros"], "MikroTik Router"),
        (["openwrt"], "OpenWrt Router"),
        (["dd-wrt"], "DD-WRT Router"),
        (["synology"], "Synology NAS"),
        (["qnap"], "QNAP NAS"),
        (["raspberry", "raspberrypi", "raspi"], "Raspberry Pi"),
        (["homepod", "homepodsensor"], "Apple HomePod"),
        (["apple tv", "appletv", "apple-tv"], "Apple TV"),
        (["airplay"], "AirPlay Device"),
        (["hap", "homekit"], "HomeKit Device"),
        (["raop"], "AirPlay/AirTunes Device"),
        (["android"], "Android Device"),
        (["watch"], "Apple Watch"),
        (["iphone"], "iPhone"),
        (["ipad"], "iPad"),
        (["macbook air", "air-von"], "MacBook Air"),
        (["macbook pro"], "MacBook Pro"),
        (["macbook", "imac", "mac mini", "mac studio", "mac pro"], "Apple Computer"),
        (["mac"], "Apple Computer"),
        (["windows", "microsoft"], "Windows PC"),
        (["linux", "debian", "ubuntu", "centos"], "Linux Host"),
        (["hp ", "hewlett"], "HP Device"),
        (["epson", "canon", "brother", "lexmark", "ricoh"], "Printer"),
        (["hikvision", "dahua", "axis", "camera", "dvr", "nvr"], "Camera/NVR"),
        (["arlo", "vmb4000", "vmb4500"], "Arlo Security Hub"),
        (["ring", "doorbell"], "Ring Device"),
        (["nest", "google home", "google wifi", "chromecast"], "Google Device"),
        (["tesla", "wallbox", "juicebox", "emporia", "chargepoint", "evse", "ocpp", "phoenix contact"], "EV Charger"),
        (["miele"], "Miele Appliance"),
        (["dyson"], "Dyson Air Purifier"),
        (["vmb", "arlo"], "Arlo Security Hub"),
        (["humax", "movistar"], "Humax Set-Top Box"),
        (["tizen", "samsung"], "Samsung Smart TV"),
        (["chromecast", "roku", "fire tv"], "Streaming Device"),
        (["philips hue", "smart home", "zigbee", "zwave"], "Smart Home Hub"),
        (["sonos"], "Sonos Speaker"),
        (["spotify"], "Spotify Device"),
        (["printer", "ipp", "cups"], "Printer"),
        (["smb", "afp", "file server"], "File Server/NAS"),
    ]

    for keywords, label in rules:
        if any(k in combined for k in keywords):
            return label

    # Service-based classification (order matters: more specific first)
    if any(s in svc_list for s in ["hap", "homekit"]):
        return "Apple HomePod"
    if any(s in svc_list for s in ["airplay", "raop", "companion-link"]):
        return "Streaming Device"
    if any(s in svc_list for s in ["smb", "afp"]):
        return "File Server/NAS"
    if "ios-rsd" in svc_list:
        return "Apple Mobile Device"
    if "ssh" in svc_list and any(s in svc_list for s in ["http", "https"]):
        return "Linux Host"
    if "ssh" in svc_list:
        return "Server/Computer"
    if any(s in svc_list for s in ["ipp", "cups"]):
        return "Printer"

    # Vendor-based fallback
    if "apple" in combined:
        return "Apple Device"
    return "Unknown"


# ── Bonjour / mDNS / NetBIOS discovery ────────────────────────────────────────

def discover_mdns_names(timeout: float = 5.0) -> dict[str, dict]:
    """
    Use zeroconf library for fast mDNS/Bonjour name discovery.
    Returns a dict mapping IP -> {name, services: [str], type: str}.
    """
    ip_map = {}
    service_types = [
        "_http._tcp.local.",
        "_https._tcp.local.",
        "_smb._tcp.local.",
        "_ssh._tcp.local.",
        "_afp._tcp.local.",
        "_raop._tcp.local.",
        "_airplay._tcp.local.",
        "_airport._tcp.local.",
        "_device-info._tcp.local.",
        "_printer._tcp.local.",
        "_ipp._tcp.local.",
        "_cups._tcp.local.",
        "_hap._tcp.local.",
        "_homekit._tcp.local.",
        "_sonos._tcp.local.",
        "_spotify-connect._tcp.local.",
        "_companion-link._tcp.local.",
        "_remotepairing._tcp.local.",
        "_apple-mobdev2._tcp.local.",
    ]

    class _Listener:
        def __init__(self):
            self.found = {}

        def add_service(self, zc, svc_type, name):
            info = zc.get_service_info(svc_type, name)
            if not info:
                return
            addresses = info.parsed_addresses()
            if not addresses:
                return
            ip = addresses[0]
            short_name = name.split(".")[0]
            svc_base = svc_type.split(".")[0]

            # Use server name (e.g. "Martys-iPhone") if available — it's the real device name
            server_name = ""
            if info.server:
                server_name = info.server.split(".")[0].replace("-", " ")

            # Prefer human-readable server name over UUID/MAC-style instance name
            best_name = short_name
            if server_name and (len(short_name) > 20 or "@" in short_name):
                best_name = server_name

            if ip not in ip_map:
                ip_map[ip] = {"name": best_name, "services": [], "type": svc_base}
            ip_map[ip]["services"].append(svc_base)
            # Update name if: no name yet, or current name is a UUID/MAC and we have a better one
            current = ip_map[ip]["name"]
            if best_name and (
                not current
                or current in ("", short_name)
                or (len(current) > 20 or "@" in current)
            ):
                ip_map[ip]["name"] = best_name

        def remove_service(self, zc, svc_type, name):
            pass

        def update_service(self, zc, svc_type, name):
            pass

    zc = Zeroconf()
    listener = _Listener()
    browsers = []
    try:
        for st in service_types:
            browsers.append(ServiceBrowser(zc, st, listener))
        time.sleep(timeout)
    finally:
        for b in browsers:
            b.cancel()
        zc.close()

    return ip_map


def probe_mdns_hostnames(ips: set[str], timeout: float = 1.0) -> dict[str, str]:
    """
    For each IP, try resolving common mDNS hostnames via dns-sd -G v4.
    Returns dict mapping IP -> hostname for successful lookups.
    Runs probes in parallel for speed.
    """
    ip_to_name = {}
    probes = [
        "raspberrypi", "raspi", "pi", "dappnode", "debian", "ubuntu",
        "server", "nas", "plex", "pihole", "homeassistant", "hassio",
    ]

    def _probe(args):
        ip, name = args
        try:
            result = subprocess.run(
                f"timeout {timeout} dns-sd -G v4 {name}.local. 2>&1",
                shell=True, capture_output=True, text=True, timeout=timeout + 1,
            )
            for line in result.stdout.split("\n"):
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m and m.group(1) == ip:
                    return (ip, name)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return (ip, None)

    # Build all (ip, name) pairs to probe in parallel
    tasks = []
    for ip in ips:
        last = ip.split(".")[-1]
        for base in probes:
            tasks.append((ip, f"{base}{last}"))
            tasks.append((ip, base))

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        for ip, name in pool.map(_probe, tasks):
            if name and ip not in ip_to_name:
                ip_to_name[ip] = name

    return ip_to_name


def get_netbios_name(ip: str) -> str:
    """Try to get NetBIOS name from a host."""
    try:
        result = subprocess.run(
            ["nmblookup", "-A", ip],
            capture_output=True, text=True, timeout=2,
        )
        m = re.search(r"(\S+)\s+<00>", result.stdout)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    return ""


def get_lldp_neighbor(ip: str) -> dict:
    """Try to get LLDP/CDP neighbor info from a host."""
    info = {}
    try:
        result = subprocess.run(
            ["lldpcli", "show", "neighbors", "details"],
            capture_output=True, text=True, timeout=2,
        )
        if result.returncode == 0:
            # Parse LLDP output for the specific IP
            for line in result.stdout.split("\n"):
                if ip in line:
                    info["lldp"] = line.strip()
    except Exception:
        pass
    return info


def resolve_device_name(ip: str, mdns_map: dict) -> str:
    """
    Try multiple methods to resolve a device name:
    1. mDNS/Bonjour discovery (zeroconf)
    2. Reverse DNS
    3. NetBIOS
    """
    # Check mDNS map first (from zeroconf)
    if ip in mdns_map:
        return mdns_map[ip].get("name", "")

    # Try reverse DNS
    hostname = reverse_dns(ip)
    if hostname:
        # Clean up hostname - remove domain suffix if it's just a local name
        clean_name = hostname.split(".")[0]
        if clean_name and clean_name != ip.split(".")[-1]:
            return clean_name

    # Try NetBIOS
    netbios = get_netbios_name(ip)
    if netbios:
        return netbios

    return ""


def scan_host(host_num: int, mdns_map: dict = None, gateway_ip: str = "") -> dict | None:
    ip = f"{SUBNET}.{host_num}"
    # Skip broadcast (.255) and network (.0) addresses
    if host_num == 255 or host_num == 0:
        return None
    pinged = ping(ip)
    if not pinged:
        # Fallback: try TCP connect to ports that Apple devices use (iPhones, HomePods block ICMP)
        fallback_ports = [62078, 5353, 7000, 7100, 49152, 49153, 80, 443, 5000, 53]
        try:
            for port in fallback_ports:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                if s.connect_ex((ip, port)) == 0:
                    pinged = True
                    s.close()
                    break
                s.close()
        except Exception:
            pass
        if not pinged:
            # Final fallback: check if in ARP table (sleeping iPhone etc.)
            mac = get_mac(ip)
            if not mac:
                return None
            # Device is in ARP but blocks all probes — create minimal record
            vendor = mac_vendor(mac)
            bonjour_name = ""
            mdns_services = []
            if mdns_map and ip in mdns_map:
                bonjour_name = mdns_map[ip].get("name", "")
                mdns_services = mdns_map[ip].get("services", [])
            display_name = bonjour_name or ""
            device_type = guess_device(display_name, "", "", vendor, mdns_services)

            # Improve classification from mDNS services
            svc_names = [s.lower() for s in mdns_services]
            if "hap" in svc_names or "homekit" in svc_names:
                if not display_name or "homepod" in display_name.lower():
                    device_type = "Apple HomePod"
                else:
                    device_type = "HomeKit Device"
            elif "airplay" in svc_names or "raop" in svc_names:
                if "apple tv" in display_name.lower():
                    device_type = "Apple TV"
                elif display_name:
                    device_type = "Apple HomePod"

            info = {
                "ip": ip, "hostname": display_name, "raw_hostname": "",
                "mac": mac, "vendor": vendor,
                "device": guess_device(display_name, "", "", vendor, mdns_services),
                "https": False, "http": False, "server": "", "title": "", "redirect": "",
                "open_ports": [], "services": [], "os_guess": "",
                "bonjour_name": bonjour_name,
                "mdns_name": (mdns_map or {}).get(ip, {}).get("name", ""),
            }
            for svc in mdns_services:
                clean = svc.lstrip("_").upper()
                entry = f"{clean}:{svc}"
                if entry not in info["services"]:
                    info["services"].append(entry)
            info["device"] = guess_device(display_name, "", "", vendor, info["services"])
            # Murata/IoT vendor = likely EV charger or smart home device
            if vendor.startswith("Wallbox") and info["device"] in ("Unknown", ""):
                info["device"] = "Wallbox EV Charger"
            if vendor.startswith("Murata") and info["device"] in ("Unknown", ""):
                info["device"] = "IoT Device (Charger/Smart Home)"
            if vendor == "Miele" and info["device"] in ("Unknown", ""):
                info["device"] = "Miele Appliance"
            if vendor == "Dyson" and info["device"] in ("Unknown", ""):
                info["device"] = "Dyson Air Purifier"
            if vendor == "Humax" and info["device"] in ("Unknown", ""):
                info["device"] = "Humax Set-Top Box"
            if vendor == "Samsung" and info["device"] in ("Unknown", ""):
                info["device"] = "Samsung Smart TV"
            # Override: if this is the gateway, classify as Router/Gateway
            if gateway_ip and ip == gateway_ip:
                info["device"] = "Router/Gateway"
                if not info["hostname"]:
                    info["hostname"] = "Gateway"

            # Apply static device name mapping (from router DHCP list)
            static = DEVICE_NAMES.get(ip)
            if static:
                static_name = static.get("name", "")
                static_type = static.get("device", "")
                if static_name and (not info["hostname"] or info["hostname"] in ("--", "") or
                    len(info["hostname"]) <= 3 or info["device"] in ("Unknown", "Apple Device")):
                    info["hostname"] = static_name
                if static_name and not info["bonjour_name"]:
                    info["bonjour_name"] = static_name
                if static_type:
                    info["device"] = static_type

            return info

    hostname = reverse_dns(ip)
    mac      = get_mac(ip)
    vendor   = mac_vendor(mac)
    web      = check_web(ip)

    # Try to get a better name from mDNS/Bonjour
    bonjour_name = ""
    mdns_services = []
    if mdns_map:
        bonjour_name = resolve_device_name(ip, mdns_map)
        if ip in mdns_map:
            mdns_services = mdns_map[ip].get("services", [])

    # Use the best available name for classification
    display_name = bonjour_name or hostname

    info = {
        "ip":       ip,
        "hostname": display_name,
        "raw_hostname": hostname,
        "mac":      mac,
        "vendor":   vendor,
        "device":   "",
        "https":    web["https"],
        "http":     web["http"],
        "server":   web["server"],
        "title":    web["title"],
        "redirect": web["redirect_url"],
        "open_ports": [],
        "services":   [],
        "os_guess":   "",
        "bonjour_name": bonjour_name,
        "mdns_name": (mdns_map or {}).get(ip, {}).get("name", ""),
    }

    # Enrich with port scan and OS detection (populates services/open_ports)
    info = enrich_device_info(info)

    # Merge zeroconf services (from mDNS discovery) into services list
    for svc in mdns_services:
        clean = svc.lstrip("_").upper()
        entry = f"{clean}:{svc}"
        if entry not in info["services"]:
            info["services"].append(entry)

    # Now classify device with full info including services
    # If enrich_device_info already identified the device (e.g. TP-Link switch), preserve it
    if info["device"] in ("Unknown", ""):
        info["device"] = guess_device(
            display_name, web["server"], web["title"], vendor,
            info.get("services", []),
        )

    # Refine classification from mDNS services
    svc_lower = [s.lower() for s in info.get("services", [])]
    if "hap" in svc_lower or "homekit" in svc_lower:
        if "homepod" in (display_name or "").lower() or "homepodsensor" in (display_name or "").lower():
            info["device"] = "Apple HomePod"
        elif info["device"] in ("Unknown", "", "Streaming Device"):
            info["device"] = "HomeKit Device"
    if ("airplay" in svc_lower or "raop" in svc_lower) and info["device"] not in ("Apple TV", "Apple HomePod"):
        if "apple tv" in (display_name or "").lower():
            info["device"] = "Apple TV"
        elif display_name and info["device"] in ("Unknown", ""):
            info["device"] = "Apple HomePod"

    # Port-based Apple device classification
    port_nums = [p["port"] for p in info.get("open_ports", [])]
    banners = [p.get("banner", "").lower() for p in info.get("open_ports", [])]
    has_airtunes = any("airtunes" in b or "airplay" in b for b in banners)
    
    if has_airtunes or ("apple" in vendor.lower() or "apple" in info.get("device", "").lower()):
        # HomePod: has DNS (53) + UPnP (5000) + iOS-RSD (62078) — no mDNS
        if 53 in port_nums and 5000 in port_nums and 62078 in port_nums:
            info["device"] = "Apple HomePod"
        # AirPlay receiver: has 7000 or 7100 open
        elif 7000 in port_nums or 7100 in port_nums:
            info["device"] = "Apple HomePod"
        # AirTunes banner = HomePod or Apple TV
        elif has_airtunes:
            if 5000 in port_nums and 8443 in port_nums:
                info["device"] = "Apple HomePod"
            else:
                info["device"] = "Apple HomePod"
        # Apple TV: has 49152 (DACP) + 62078
        elif 49152 in port_nums and 62078 in port_nums:
            info["device"] = "Apple TV"

    # Override: if this is the gateway, classify as Router/Gateway
    if gateway_ip and ip == gateway_ip:
        info["device"] = "Router/Gateway"
        if not info["hostname"]:
            info["hostname"] = "Gateway"

    # Apply static device name mapping (from router DHCP list)
    static = DEVICE_NAMES.get(ip)
    if static:
        static_name = static.get("name", "")
        static_type = static.get("device", "")
        # Always use static name if available and detected name is generic/missing
        generic_names = ("--", "", "gateway", "router", "switch", "unknown")
        if static_name and (not info["hostname"] or info["hostname"].lower() in generic_names or
            len(info["hostname"]) <= 3 or info["device"] in ("Unknown", "Apple Device")):
            info["hostname"] = static_name
        if static_name and not info["bonjour_name"]:
            info["bonjour_name"] = static_name
        # Use static device type — always prefer it over auto-detected for known devices
        if static_type:
            info["device"] = static_type

    return info


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    print(f"\nLAN Scanner — {SUBNET}.{START}–{SUBNET}.{END}")
    print(f"    Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"    Pinging {END - START + 1} hosts with {MAX_WORKERS} parallel workers...\n")

    gateway_ip = get_default_gateway()
    if gateway_ip:
        print(f"    Default gateway: {gateway_ip}\n")

    results = []
    completed = 0
    total = END - START + 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        future_map = {pool.submit(scan_host, n, None, gateway_ip): n for n in range(START, END + 1)}
        for future in concurrent.futures.as_completed(future_map):
            completed += 1
            sys.stdout.write(f"\r    Progress: {completed}/{total}")
            sys.stdout.flush()
            res = future.result()
            if res:
                results.append(res)

    print("\n")

    print("    Broadcasting TP-Link Easy Smart discovery probe...")
    switches = discover_tplink_switches(timeout=2.0)
    print()

    if not results and not switches:
        print("  No hosts found.")
        return

    results.sort(key=lambda r: int(r["ip"].split(".")[-1]))

    col_w = {"ip": 15, "hostname": 28, "device": 24, "web": 10, "info": 40}
    sep   = "\u2500" * (sum(col_w.values()) + len(col_w) * 3 + 1)

    header = (
        f"{'IP':<{col_w['ip']}} | "
        f"{'Hostname':<{col_w['hostname']}} | "
        f"{'Device Type':<{col_w['device']}} | "
        f"{'Web UI':<{col_w['web']}} | "
        f"{'Title / Server':<{col_w['info']}}"
    )
    if results:
        print(sep)
        print(header)
        print(sep)

    for r in results:
        web_ui = ""
        if r["https"]:
            web_ui = f"HTTPS  https://{r['ip']}"
        elif r["http"]:
            web_ui = f"HTTP   http://{r['ip']}"
        else:
            web_ui = "\u2014"

        info = r["title"] or r["server"] or (r["redirect"] or "")
        if not info and (r["https"] or r["http"]):
            info = "(web UI, no title)"
        if r["vendor"]:
            info = f"[{r['vendor']}] {info}".strip()
        elif r["mac"]:
            info = f"[MAC {r['mac']}] {info}".strip()

        hostname_display = r["hostname"][:col_w["hostname"]]
        device_display   = r["device"][:col_w["device"]]

        print(
            f"{r['ip']:<{col_w['ip']}} | "
            f"{hostname_display:<{col_w['hostname']}} | "
            f"{device_display:<{col_w['device']}} | "
            f"{('HTTPS' if r['https'] else ('HTTP' if r['http'] else '\u2014')):<{col_w['web']}} | "
            f"{info[:col_w['info']]}"
        )

        if r["https"] or r["http"]:
            scheme = "https" if r["https"] else "http"
            url    = r["redirect"] if r["redirect"] else f"{scheme}://{r['ip']}"
            print(f"{'':>{col_w['ip']}}   {'':>{col_w['hostname']}}   {'':>{col_w['device']}}   -> {url}")

    if results:
        print(sep)
        print(f"\n  {len(results)} host(s) found.\n")

    if switches:
        print("  TP-Link Easy Smart switch(es) found via broadcast probe:")
        for sw in switches:
            model = sw.get("model", "Easy Smart switch")
            ip    = sw.get("ip", "?")
            mac   = sw.get("mac", "?")
            ports = f" . {sw['ports']} ports" if "ports" in sw else ""
            fw    = f" . fw {sw['firmware']}" if sw.get("firmware") else ""
            host  = f" . '{sw['hostname']}'" if sw.get("hostname") else ""
            print(f"      {model:<14} IP {ip:<15} MAC {mac}{ports}{fw}{host}")
        print()

    net_keywords = ("switch", "access point", "router", "extender", "repeater")
    net_hosts = [
        r for r in results
        if any(k in r["device"].lower() for k in net_keywords) or r["vendor"]
    ]
    if net_hosts:
        print("  Networking devices (switches / APs / routers):")
        for r in net_hosts:
            label = r["device"]
            if r["vendor"]:
                label += f"  ({r['vendor']})"
            mac = f"  {r['mac']}" if r["mac"] else ""
            print(f"      {r['ip']:<15} {label}{mac}")
        print()

    web_hosts = [r for r in results if r["https"] or r["http"]]
    if web_hosts:
        print("  Devices with a Web UI:")
        for r in web_hosts:
            scheme = "https" if r["https"] else "http"
            url    = f"{scheme}://{r['ip']}"
            label  = r["title"] or r["device"]
            print(f"      {url:<28}  {label}")
        print()

    if not switches:
        print("  No TP-Link Easy Smart switch answered the broadcast probe.")
        print()


if __name__ == "__main__":
    main()
