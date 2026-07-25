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
import struct
import time
import uuid
from datetime import datetime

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


# ── helpers ───────────────────────────────────────────────────────────────────

def ping(ip: str) -> bool:
    """Return True if host responds to a single ICMP ping."""
    result = subprocess.run(
        ["ping", "-c", "1", "-W", str(PING_TIMEOUT), ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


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


# OUI prefixes (first 3 octets) → vendor. Curated for common networking gear.
# A switch usually announces its manufacturer here even with no web UI.
OUI_VENDORS = {
    # TP-Link
    "00:31:92": "TP-Link", "50:c7:bf": "TP-Link", "98:da:c4": "TP-Link",
    "60:32:b1": "TP-Link", "a4:2b:b0": "TP-Link", "ac:84:c6": "TP-Link",
    "f4:f2:6d": "TP-Link", "54:af:97": "TP-Link",
    # Netgear
    "00:09:5b": "Netgear", "00:14:6c": "Netgear", "20:e5:2a": "Netgear",
    "9c:d3:6d": "Netgear", "a0:40:a0": "Netgear", "b0:7f:b9": "Netgear",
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
    # AVM FRITZ!
    "00:04:0e": "AVM", "08:96:d7": "AVM", "34:31:c4": "AVM", "c0:25:e9": "AVM",
}


def mac_vendor(mac: str) -> str:
    """Map a MAC's OUI prefix to a known vendor, or empty string."""
    if not mac:
        return ""
    return OUI_VENDORS.get(mac[:8], "")


# ── TP-Link Easy Smart switch discovery ───────────────────────────────────────
# Easy Smart switches (TL-SG1xxE / TL-SG6xxE, incl. the TL-SG608E) ignore ICMP
# ping and ship with a static default IP of 192.168.0.1 and the DHCP client OFF.
# So a normal ping/ARP sweep never sees them. They ARE reachable via a Layer-2
# UDP broadcast probe — the "Easy Smart Configuration Utility" protocol — and
# reply with their model/MAC/IP even when on a different subnet.
# Packets are obfuscated with a fixed RC4-style key.
# Refs: github.com/pklaus/smrt , chrisdcmoore.co.uk Easy Smart write-up.

TP_DISCOVERY_PORT = 29808   # the switch listens here
TP_RESPONSE_PORT  = 29809   # replies come back to this port
TP_HEADER_FMT     = "!bb6s6shihhhhi"
TP_PACKET_END     = b"\xff\xff\x00\x00"

# 256-byte permutation used directly as the RC4 S-box (encode == decode).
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
    s = list(_TP_KEY)          # fresh copy each call — the loop mutates s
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
        if dtype == -1:            # 0xffff -> end marker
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
        1,                          # version
        0,                          # op_code = DISCOVERY
        b"\x00" * 6,                # switch_mac (unknown yet)
        _tp_host_mac(),             # host_mac
        1,                          # sequence_id
        0,                          # error_code
        32 + len(TP_PACKET_END),    # check_length
        0,                          # fragment_offset
        0,                          # flag
        0,                          # token_id
        0,                          # checksum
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
                # grab <title>
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    result["title"] = m.group(1).strip()[:80]
                break  # stop after first success
        except urllib.error.HTTPError as e:
            # 301/302 still means there's a web UI
            if e.code in (301, 302, 303, 307, 308):
                result[scheme] = True
                result["redirect_url"] = e.headers.get("Location", "")
                result["server"] = e.headers.get("Server", "")
                break
        except Exception:
            pass

    return result


def guess_device(hostname: str, server: str, title: str, vendor: str = "") -> str:
    """Heuristic device-type guess from hostname/server/title/MAC-vendor."""
    combined = " ".join([hostname, server, title, vendor]).lower()

    rules = [
        # networking infrastructure first — switch/AP keywords are strong signals
        (["switch", "gs1", "gs3", "gs5", "gs7", "gs9", "tl-sg",
          "tl-sl", "netonix", "edgeswitch", "powerconnect"], "Network Switch"),
        (["access point", "accesspoint", "wap", "unifi-ap",
          "wifi-ap"],                       "Wi-Fi Access Point"),
        (["repeater", "extender", "range ext", "re200", "re300",
          "re450", "re650"],                "Wi-Fi Extender/Repeater"),
        (["asus"],                          "ASUS Router/Extender"),
        (["zyxel"],                          "Zyxel Switch/Router"),
        (["trendnet"],                       "TRENDnet Switch"),
        (["tenda"],                          "Tenda Device"),
        (["d-link", "dlink"],                "D-Link Switch/Router"),
        (["tp-link", "tplink"],              "TP-Link Switch/Router"),
        (["netgear"],                        "Netgear Device"),
        (["fritzbox", "fritz!box"],          "AVM FRITZ!Box"),
        (["ubiquiti", "unifi", "edgeos"],    "Ubiquiti Device"),
        (["mikrotik", "routeros"],           "MikroTik Router"),
        (["openwrt"],                        "OpenWrt Router"),
        (["dd-wrt"],                         "DD-WRT Router"),
        (["synology"],                       "Synology NAS"),
        (["qnap"],                           "QNAP NAS"),
        (["raspberry", "raspberrypi"],       "Raspberry Pi"),
        (["android"],                        "Android Device"),
        (["apple", "iphone", "ipad", "mac"],"Apple Device"),
        (["windows", "microsoft"],           "Windows PC"),
        (["linux"],                          "Linux Host"),
        (["hp ", "hewlett"],                 "HP Device"),
        (["epson", "canon", "brother",
          "lexmark", "ricoh"],              "Printer"),
        (["hikvision", "dahua", "axis",
          "camera", "dvr", "nvr"],          "Camera/NVR"),
        (["chromecast", "roku", "fire tv",
          "appletv", "apple-tv"],           "Streaming Device"),
        (["philips hue", "smart home",
          "zigbee", "zwave"],               "Smart Home Hub"),
    ]

    for keywords, label in rules:
        if any(k in combined for k in keywords):
            return label
    return "Unknown"


def scan_host(host_num: int) -> dict | None:
    ip = f"{SUBNET}.{host_num}"
    if not ping(ip):
        return None

    hostname = reverse_dns(ip)
    mac      = get_mac(ip)
    vendor   = mac_vendor(mac)
    web      = check_web(ip)
    device   = guess_device(hostname, web["server"], web["title"], vendor)

    return {
        "ip":       ip,
        "hostname": hostname,
        "mac":      mac,
        "vendor":   vendor,
        "device":   device,
        "https":    web["https"],
        "http":     web["http"],
        "server":   web["server"],
        "title":    web["title"],
        "redirect": web["redirect_url"],
    }


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    print(f"\n🔍  LAN Scanner — {SUBNET}.{START}–{SUBNET}.{END}")
    print(f"    Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"    Pinging {END - START + 1} hosts with {MAX_WORKERS} parallel workers…\n")

    results = []
    completed = 0
    total = END - START + 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        future_map = {pool.submit(scan_host, n): n for n in range(START, END + 1)}
        for future in concurrent.futures.as_completed(future_map):
            completed += 1
            sys.stdout.write(f"\r    Progress: {completed}/{total}")
            sys.stdout.flush()
            res = future.result()
            if res:
                results.append(res)

    print("\n")

    # ── Layer-2 broadcast discovery for TP-Link Easy Smart switches
    print("    Broadcasting TP-Link Easy Smart discovery probe…")
    switches = discover_tplink_switches(timeout=2.0)
    print()

    if not results and not switches:
        print("  No hosts found.")
        return

    results.sort(key=lambda r: int(r["ip"].split(".")[-1]))

    # ── table header
    col_w = {"ip": 15, "hostname": 28, "device": 24, "web": 10, "info": 40}
    sep   = "─" * (sum(col_w.values()) + len(col_w) * 3 + 1)

    header = (
        f"{'IP':<{col_w['ip']}} │ "
        f"{'Hostname':<{col_w['hostname']}} │ "
        f"{'Device Type':<{col_w['device']}} │ "
        f"{'Web UI':<{col_w['web']}} │ "
        f"{'Title / Server':<{col_w['info']}}"
    )
    if results:
        print(sep)
        print(header)
        print(sep)

    for r in results:
        web_ui = ""
        if r["https"]:
            web_ui = f"✅ HTTPS  https://{r['ip']}"
        elif r["http"]:
            web_ui = f"⚠️  HTTP   http://{r['ip']}"
        else:
            web_ui = "—"

        info = r["title"] or r["server"] or (r["redirect"] or "")
        if not info and (r["https"] or r["http"]):
            info = "(web UI, no title)"
        # prepend MAC vendor — the most reliable signal for switches/APs
        if r["vendor"]:
            info = f"[{r['vendor']}] {info}".strip()
        elif r["mac"]:
            info = f"[MAC {r['mac']}] {info}".strip()

        hostname_display = r["hostname"][:col_w["hostname"]]
        device_display   = r["device"][:col_w["device"]]
        web_display      = web_ui[:col_w["web"]+30]   # wider column for URL

        print(
            f"{r['ip']:<{col_w['ip']}} │ "
            f"{hostname_display:<{col_w['hostname']}} │ "
            f"{device_display:<{col_w['device']}} │ "
            f"{('✅ HTTPS' if r['https'] else ('⚠️  HTTP' if r['http'] else '—')):<{col_w['web']}} │ "
            f"{info[:col_w['info']]}"
        )

        # print web URL on next line if present
        if r["https"] or r["http"]:
            scheme = "https" if r["https"] else "http"
            url    = r["redirect"] if r["redirect"] else f"{scheme}://{r['ip']}"
            print(f"{'':>{col_w['ip']}}   {'':>{col_w['hostname']}}   {'':>{col_w['device']}}   → {url}")

    if results:
        print(sep)
        print(f"\n  {len(results)} host(s) found.\n")

    # ── TP-Link Easy Smart switches found via broadcast (incl. off-subnet ones)
    if switches:
        print("  🟢  TP-Link Easy Smart switch(es) found via broadcast probe:")
        for sw in switches:
            model = sw.get("model", "Easy Smart switch")
            ip    = sw.get("ip", "?")
            mac   = sw.get("mac", "?")
            ports = f" · {sw['ports']} ports" if "ports" in sw else ""
            fw    = f" · fw {sw['firmware']}" if sw.get("firmware") else ""
            host  = f" · '{sw['hostname']}'" if sw.get("hostname") else ""
            print(f"      {model:<14} IP {ip:<15} MAC {mac}{ports}{fw}{host}")
            # warn if the switch is on a different subnet than this scan
            if ip != "?" and not ip.startswith(SUBNET + "."):
                print(f"          ⚠️  {ip} is on a DIFFERENT subnet than {SUBNET}.0/24 —")
                print(f"              it won't be reachable until you change its IP or")
                print(f"              your computer's. Use the TP-Link Easy Smart")
                print(f"              Configuration Utility to set it into {SUBNET}.x.")
        print()

    # ── summary of networking infrastructure (switches, APs, routers, extenders)
    net_keywords = ("switch", "access point", "router", "extender", "repeater")
    net_hosts = [
        r for r in results
        if any(k in r["device"].lower() for k in net_keywords) or r["vendor"]
    ]
    if net_hosts:
        print("  🔌  Networking devices (switches / APs / routers):")
        for r in net_hosts:
            label = r["device"]
            if r["vendor"]:
                label += f"  ({r['vendor']})"
            mac = f"  {r['mac']}" if r["mac"] else ""
            print(f"      {r['ip']:<15} {label}{mac}")
        print()

    # ── summary of web-UI devices
    web_hosts = [r for r in results if r["https"] or r["http"]]
    if web_hosts:
        print("  🌐  Devices with a Web UI:")
        for r in web_hosts:
            scheme = "https" if r["https"] else "http"
            url    = f"{scheme}://{r['ip']}"
            label  = r["title"] or r["device"]
            print(f"      {url:<28}  {label}")
        print()

    # ── note on switch visibility
    if not switches:
        print("  ℹ️  No TP-Link Easy Smart switch answered the broadcast probe.")
        print("     • A fully UNMANAGED switch has no IP at all (Layer 2 only) and")
        print("       can never be found by any scan — that's normal.")
        print("     • A TL-SG608E IS an Easy Smart switch, so it should answer. If")
        print("       it didn't: it may be on a firewalled/guest VLAN, powered down,")
        print("       running newer firmware with the legacy protocol disabled, or")
        print("       reachable only from its own segment. Try running this script")
        print("       on the same switch/VLAN, or temporarily set your Mac to a")
        print("       192.168.0.x address and browse to http://192.168.0.1 (the")
        print("       factory default for the TL-SG608E).")
        print()


if __name__ == "__main__":
    main()
