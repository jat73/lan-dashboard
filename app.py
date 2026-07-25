#!/usr/bin/env python3
"""
LAN Dashboard — Flask API backend
Serves the futuristic dashboard and exposes scanning logic as JSON.
Run with: python3 app.py
"""

import concurrent.futures
import json
import os
import sys
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, send_from_directory

# Add the current directory to path so we can import lan_scan
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lan_scan

app = Flask(__name__, static_folder="static")

# ── state ─────────────────────────────────────────────────────────────────────

scan_results = []
previous_scan_results = []
new_devices = []
last_scan_time = None
is_scanning = False
scan_lock = threading.Lock()

# Server state
server_running = True
server_start_time = None


# ── background scanner ────────────────────────────────────────────────────────

def run_scan():
    """Run the LAN scan in a background thread with progress tracking."""
    global scan_results, previous_scan_results, new_devices, last_scan_time, is_scanning

    with scan_lock:
        if is_scanning:
            return
        is_scanning = True

    try:
        lan_scan.update_progress("mdns", message="Discovering Bonjour/mDNS names...")
        mdns_map = lan_scan.discover_mdns_names(timeout=10.0)

        gateway_ip = lan_scan.get_default_gateway()

        total = lan_scan.END - lan_scan.START + 1
        lan_scan.update_progress("scanning", total=total, message=f"Scanning {total} hosts...")

        results = []
        completed = 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=lan_scan.MAX_WORKERS) as pool:
            future_map = {
                pool.submit(lan_scan.scan_host, n, mdns_map, gateway_ip): n
                for n in range(lan_scan.START, lan_scan.END + 1)
            }
            for future in concurrent.futures.as_completed(future_map):
                completed += 1
                lan_scan.update_progress("scanning", completed=completed)
                res = future.result()
                if res:
                    results.append(res)

        lan_scan.update_progress("switches", message="Discovering TP-Link switches...")
        switches = lan_scan.discover_tplink_switches(timeout=2.0)

        existing_macs = {r.get("mac") for r in results}
        for sw in switches:
            mac = sw.get("mac", "")
            if mac and mac not in existing_macs:
                results.append({
                    "ip": sw.get("ip", "?"),
                    "hostname": sw.get("hostname", ""),
                    "mac": mac,
                    "vendor": "TP-Link",
                    "device": sw.get("model", "TP-Link Easy Smart Switch"),
                    "https": False,
                    "http": False,
                    "server": "",
                    "title": "",
                    "redirect": "",
                    "ports": sw.get("ports", 0),
                    "firmware": sw.get("firmware", ""),
                    "is_switch": True,
                    "open_ports": [],
                    "services": [],
                    "os_guess": "",
                    "bonjour_name": "",
                    "mdns_name": "",
                })
                existing_macs.add(mac)

        # Probe mDNS hostnames for all discovered IPs
        lan_scan.update_progress("mdns-probe", message="Resolving mDNS hostnames...")
        all_ips = {r["ip"] for r in results if r.get("ip")}
        mdns_names = lan_scan.probe_mdns_hostnames(all_ips, timeout=2.0)
        for r in results:
            ip = r.get("ip", "")
            if ip in mdns_names:
                name = mdns_names[ip]
                r["mdns_name"] = name
                if not r.get("bonjour_name") and not r.get("hostname"):
                    r["hostname"] = name

        results.sort(key=lambda r: int(r["ip"].split(".")[-1]) if r["ip"] != "?" else 0)

        previous_macs = {r.get("mac") for r in previous_scan_results if r.get("mac")}
        current_macs = {r.get("mac") for r in results if r.get("mac")}
        new_macs = current_macs - previous_macs

        with scan_lock:
            previous_scan_results = list(scan_results)
            scan_results = results
            new_devices = [r for r in results if r.get("mac") in new_macs]
            last_scan_time = datetime.now().isoformat()

        lan_scan.update_progress("complete", completed=total, total=total, message="Scan complete")

    finally:
        with scan_lock:
            is_scanning = False


# ── API routes ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/scan", methods=["GET"])
def api_scan():
    """Trigger a scan (fire-and-forget) and return immediately."""
    if is_scanning:
        with scan_lock:
            return jsonify({
                "status": "scanning",
                "scan_time": last_scan_time,
                "device_count": len(scan_results),
                "new_device_count": len(new_devices),
                "devices": scan_results,
            })

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    with scan_lock:
        return jsonify({
            "status": "scanning",
            "scan_time": last_scan_time,
            "device_count": len(scan_results),
            "new_device_count": len(new_devices),
            "devices": scan_results,
        })


@app.route("/api/progress", methods=["GET"])
def api_progress():
    """Return scan progress information."""
    return jsonify({
        "phase": lan_scan.scan_progress["phase"],
        "completed": lan_scan.scan_progress["completed"],
        "total": lan_scan.scan_progress["total"],
        "message": lan_scan.scan_progress["message"],
        "scanning": is_scanning,
    })


@app.route("/api/status", methods=["GET"])
def api_status():
    """Return current cached results without triggering a new scan."""
    with scan_lock:
        return jsonify({
            "status": "ok",
            "scanning": is_scanning,
            "scan_time": last_scan_time,
            "device_count": len(scan_results),
            "new_device_count": len(new_devices),
            "new_devices": [r["ip"] + " (" + r.get("hostname", r.get("device", "")) + ")" for r in new_devices],
            "devices": scan_results,
        })


@app.route("/api/server/status", methods=["GET"])
def api_server_status():
    """Return server status information."""
    global server_start_time
    if server_start_time is None:
        server_start_time = datetime.now().isoformat()
    
    return jsonify({
        "status": "running",
        "server_time": datetime.now().isoformat(),
        "uptime_start": server_start_time,
        "https_enabled": True,
        "port": 8443,
        "scanning": is_scanning,
        "last_scan": last_scan_time,
    })


@app.route("/api/server/stop", methods=["POST"])
def api_server_stop():
    """Stop the server."""
    import threading
    def shutdown():
        import time
        time.sleep(0.5)
        os._exit(0)
    threading.Thread(target=shutdown, daemon=True).start()
    return jsonify({
        "status": "ok",
        "message": "Server is shutting down."
    })


@app.route("/api/server/start-scan", methods=["POST"])
def api_start_scan():
    """Start a network scan."""
    if is_scanning:
        return jsonify({
            "status": "error",
            "message": "Scan already in progress"
        })
    
    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()
    
    return jsonify({
        "status": "ok",
        "message": "Scan started"
    })


# ── main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    server_start_time = datetime.now().isoformat()
    
    cert_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")
    cert_path = os.path.join(cert_dir, "cert.pem")
    key_path = os.path.join(cert_dir, "key.pem")
    
    if not os.path.exists(cert_path) or not os.path.exists(key_path):
        print("\n  SSL certificates not found. Generating self-signed certificates...")
        os.makedirs(cert_dir, exist_ok=True)
        import subprocess
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path, "-out", cert_path,
            "-days", "365", "-nodes", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"
        ], check=True)
        print("  Certificates generated successfully.\n")
    
    print(f"\n  LAN Dashboard starting at https://localhost:8443\n")
    print(f"  Note: Your browser will warn about the self-signed certificate.")
    print(f"  Click 'Advanced' -> 'Proceed to localhost' to continue.\n")
    
    app.run(host="0.0.0.0", port=8443, ssl_context=(cert_path, key_path), debug=False)
