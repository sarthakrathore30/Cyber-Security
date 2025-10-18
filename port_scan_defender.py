#!/usr/bin/env python3
"""
port_scan_defender.py

Detects connect-style port scans by sniffing incoming TCP packets and
tracking how many *distinct destination ports* a source IP attempts within
a short time window. Optionally blocks offending IPs using iptables (Linux).

Usage:
    sudo python3 port_scan_defender.py --interface eth0
    sudo python3 port_scan_defender.py --interface any --dry-run

Important:
 - Run only in a lab/test environment where you have permission.
 - Requires root to sniff packets and to install iptables rules.
"""

import argparse
import json
import csv
import time
import os
import sys
import threading
import subprocess
from collections import defaultdict, deque
from datetime import datetime, timezone

try:
    # Prefer scapy for portability
    from scapy.all import sniff, TCP, IP, conf
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

# --------------------------
# Configuration (tuneable)
# --------------------------
WINDOW_SECONDS = 10          # sliding window to observe distinct ports
THRESHOLD_PORTS = 25        # if a source hits >= this many distinct dst ports in WINDOW -> alert
CLEANUP_INTERVAL = 5        # how frequently (seconds) we purge old entries
BLOCK_DURATION = 300        # seconds to keep iptables block (if not in dry-run)
BLOCK_WITH_IPTABLES = True  # default behavior (can be disabled with --no-block)
WHITELIST = {"127.0.0.1", "::1"}  # don't block localhost; extend for lab safe hosts
LOG_DIR = "./defender_logs"
ALERT_JSON = os.path.join(LOG_DIR, "alerts.json")
ALERT_CSV = os.path.join(LOG_DIR, "alerts.csv")

# Internal state
# For each src_ip -> dict of dst_port -> last_seen_timestamp
per_src_ports = defaultdict(dict)
# For reverse lookup of blocked IPs -> unblock_at_time
blocked_ips = {}

state_lock = threading.Lock()

# Ensure log dir exists
os.makedirs(LOG_DIR, exist_ok=True)


def now_ts():
    return time.time()


def human_ts(ts=None):
    if ts is None:
        ts = now_ts()
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def log_alert(alert):
    """Append alert dict to JSON + CSV"""
    # JSON append as list
    try:
        existing = []
        if os.path.exists(ALERT_JSON):
            with open(ALERT_JSON, 'r') as f:
                try:
                    existing = json.load(f)
                except Exception:
                    existing = []
        existing.append(alert)
        with open(ALERT_JSON, 'w') as f:
            json.dump(existing, f, indent=2)
    except Exception as e:
        print(f"[!] Failed to write JSON alert: {e}")

    # CSV
    try:
        write_header = not os.path.exists(ALERT_CSV)
        with open(ALERT_CSV, 'a', newline='') as csvfile:
            fieldnames = ['timestamp', 'src_ip', 'unique_dst_ports', 'ports_sample', 'action', 'notes']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            if write_header:
                writer.writeheader()
            writer.writerow({
                'timestamp': alert.get('timestamp'),
                'src_ip': alert.get('src_ip'),
                'unique_dst_ports': alert.get('unique_dst_ports'),
                'ports_sample': ",".join(map(str, alert.get('ports_sample', [])[:10])),
                'action': alert.get('action'),
                'notes': alert.get('notes', '')
            })
    except Exception as e:
        print(f"[!] Failed to write CSV alert: {e}")


def apply_iptables_block(ip):
    """Attempt to block IP with iptables. Returns True if rule added."""
    if not BLOCK_WITH_IPTABLES:
        return False

    if sys.platform != "linux":
        print_warning = lambda m: print(f"[WARN] {m}")
        print_warning("iptables blocking is supported only on Linux. Skipping block.")
        return False

    # Basic check for iptables availability
    if not shutil_which("iptables"):
        print("[WARN] iptables not present on system; cannot block.")
        return False

    try:
        # Insert a drop rule for the source IP
        cmd = ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "port_scan_defender"]
        subprocess.run(cmd, check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Failed to add iptables rule: {e}")
        return False
    except Exception as e:
        print(f"[ERROR] Exception while adding iptables rule: {e}")
        return False


def remove_iptables_block(ip):
    """Remove iptables rules inserted by this tool for the IP."""
    if sys.platform != "linux":
        return False
    if not shutil_which("iptables"):
        return False

    try:
        # Remove any rule that matches the source and our comment
        # This is a simple approach: delete all DROP rules matching source IP
        # Iterate to remove multiple possible rules.
        while True:
            # Get rules with line numbers
            p = subprocess.run(["iptables", "-L", "INPUT", "--line-numbers", "-n"], check=True, capture_output=True, text=True)
            lines = p.stdout.splitlines()
            found = False
            for line in lines:
                if ip in line and "DROP" in line and "port_scan_defender" in line:
                    # line starts with line number
                    parts = line.split()
                    line_number = parts[0]
                    subprocess.run(["iptables", "-D", "INPUT", line_number], check=True)
                    found = True
                    break
            if not found:
                break
        return True
    except Exception as e:
        print(f"[ERROR] Exception while removing iptables rule: {e}")
        return False


def shutil_which(cmd):
    """Small compatibility wrapper for shutil.which without importing heavy modules multiple times."""
    try:
        import shutil
        return shutil.which(cmd)
    except Exception:
        return None


def handle_detected_scan(src_ip, ports_dict, dry_run=False):
    """Called when a scan threshold is hit for src_ip"""
    unique_ports = list(ports_dict.keys())
    alert = {
        "timestamp": human_ts(),
        "src_ip": src_ip,
        "unique_dst_ports": len(unique_ports),
        "ports_sample": unique_ports[:100],
        "action": "logged",
        "notes": ""
    }

    # If whitelisted, just log and skip blocking
    if src_ip in WHITELIST:
        alert['notes'] = "src is whitelisted; no block applied"
        print(f"[ALERT - WHITELISTED] {src_ip} scanned {len(unique_ports)} ports within window; logged only.")
        log_alert(alert)
        return

    # If dry run: do not block, only log
    if dry_run:
        alert['action'] = "dry-run (no block)"
        alert['notes'] = "dry-run mode; no iptables applied"
        print(f"[ALERT - DRY-RUN] {src_ip} scanned {len(unique_ports)} ports. Would block (dry-run).")
        log_alert(alert)
        return

    # Otherwise try to block using iptables
    success = apply_iptables_block(src_ip)
    if success:
        alert['action'] = f"blocked for {BLOCK_DURATION}s"
        # record unblock time
        with state_lock:
            blocked_ips[src_ip] = now_ts() + BLOCK_DURATION
        print(f"[ALERT] {src_ip} scanned {len(unique_ports)} ports. Blocked via iptables for {BLOCK_DURATION} seconds.")
    else:
        alert['action'] = "failed to block"
        alert['notes'] = "iptables add failed or unsupported"
        print(f"[ALERT] {src_ip} scanned {len(unique_ports)} ports. Failed to block (see logs).")

    log_alert(alert)


def cleanup_worker():
    """Background thread: purge stale port entries and remove expired blocks."""
    while True:
        time.sleep(CLEANUP_INTERVAL)
        current = now_ts()
        cutoff = current - WINDOW_SECONDS
        with state_lock:
            # Purge old port entries older than WINDOW_SECONDS
            for src in list(per_src_ports.keys()):
                ports = per_src_ports[src]
                for port, ts in list(ports.items()):
                    if ts < cutoff:
                        del ports[port]
                if not ports:
                    del per_src_ports[src]

            # Expire blocks
            for ip, unblock_at in list(blocked_ips.items()):
                if current >= unblock_at:
                    # remove iptables rule
                    removed = remove_iptables_block(ip)
                    if removed:
                        print(f"[INFO] Unblocked {ip} after expiry.")
                    else:
                        print(f"[INFO] Block expiry for {ip} reached; attempted removal (may require manual cleanup).")
                    del blocked_ips[ip]


def packet_handler_scapy(pkt, dry_run=False):
    """Handle sniffed packets via scapy"""
    if not pkt.haslayer(TCP) or not pkt.haslayer(IP):
        return

    ip_layer = pkt[IP]
    tcp_layer = pkt[TCP]

    src_ip = ip_layer.src
    dst_port = int(tcp_layer.dport)

    # We're interested in SYNs (initial connect attempts) but count any TCP packet to dst port
    # Check SYN flag
    syn_flag = tcp_layer.flags & 0x02 != 0

    # For connect-scanner detection, counting SYNs is sufficient
    if not syn_flag:
        # optionally still count non-SYN if desired; here we count SYN only for accuracy
        return

    current = now_ts()
    with state_lock:
        per_src_ports[src_ip][dst_port] = current
        unique_count = len(per_src_ports[src_ip])
    if unique_count >= THRESHOLD_PORTS:
        # Copy snapshot of ports for logging then reset the tracked ports for that source
        with state_lock:
            ports_snapshot = dict(per_src_ports[src_ip])
            # Reset to avoid repeated alerts immediately
            per_src_ports[src_ip] = {}
        handle_detected_scan(src_ip, ports_snapshot, dry_run=dry_run)


def packet_handler_raw(frame, dry_run=False):
    """Raw AF_PACKET frame handler fallback (Linux-only). Parse minimal IP/TCP headers."""
    # frame is bytes from socket.recv
    # Minimal parsing: Ethernet (14) + IPv4 header + TCP header
    if len(frame) < 14 + 20 + 20:
        return
    eth_type = int.from_bytes(frame[12:14], byteorder='big')
    # Only IPv4 (0x0800)
    if eth_type != 0x0800:
        return
    ip_offset = 14
    ver_ihl = frame[ip_offset]
    ihl = (ver_ihl & 0x0F) * 4
    proto = frame[ip_offset + 9]
    if proto != 6:
        return  # not TCP
    src_ip = ".".join(map(str, frame[ip_offset+12:ip_offset+16]))
    # dst_ip = ".".join(map(str, frame[ip_offset+16:ip_offset+20]))
    tcp_offset = ip_offset + ihl
    src_port = int.from_bytes(frame[tcp_offset:tcp_offset+2], byteorder='big')
    dst_port = int.from_bytes(frame[tcp_offset+2:tcp_offset+4], byteorder='big')
    flags = frame[tcp_offset+13]
    syn_flag = (flags & 0x02) != 0
    if not syn_flag:
        return

    current = now_ts()
    with state_lock:
        per_src_ports[src_ip][dst_port] = current
        unique_count = len(per_src_ports[src_ip])
    if unique_count >= THRESHOLD_PORTS:
        with state_lock:
            ports_snapshot = dict(per_src_ports[src_ip])
            per_src_ports[src_ip] = {}
        handle_detected_scan(src_ip, ports_snapshot, dry_run=dry_run)


def start_scapy_sniff(interface, dry_run=False, bpf_filter="tcp"):
    """Start scapy sniff (blocking)."""
    print(f"[INFO] Starting scapy sniff on iface={interface} (filter='tcp') - press Ctrl+C to stop")
    # scapy's sniff will call our callback for each packet
    sniff(iface=interface, filter=bpf_filter, prn=lambda pkt: packet_handler_scapy(pkt, dry_run=dry_run), store=False)


def start_raw_socket_sniff(interface, dry_run=False):
    """Start a raw AF_PACKET socket and read frames (Linux only)."""
    import socket
    # Use ETH_P_ALL to capture all Ethernet frames
    ETH_P_ALL = 0x0003
    print(f"[INFO] Starting raw socket sniff on iface={interface} (Linux AF_PACKET) - press Ctrl+C to stop")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        s.bind((interface, 0))
    except Exception as e:
        print(f"[ERROR] Failed to bind raw socket to {interface}: {e}")
        s.close()
        return
    while True:
        frame = s.recv(65535)
        packet_handler_raw(frame, dry_run=dry_run)


def parse_args():
    parser = argparse.ArgumentParser(description="Port-scan defender - detects connect-style port scans and optionally blocks them.")
    parser.add_argument('--interface', '-i', required=True, help="Network interface to sniff (or 'any' for scapy).")
    parser.add_argument('--threshold', type=int, default=THRESHOLD_PORTS, help=f"Distinct dst ports threshold (default {THRESHOLD_PORTS})")
    parser.add_argument('--window', type=int, default=WINDOW_SECONDS, help=f"Sliding window in seconds (default {WINDOW_SECONDS})")
    parser.add_argument('--block-duration', type=int, default=BLOCK_DURATION, help=f"Block duration seconds (default {BLOCK_DURATION})")
    parser.add_argument('--no-block', action='store_true', help="Do not apply iptables block; only log (overrides default block setting).")
    parser.add_argument('--dry-run', action='store_true', help="Detect and log but do not apply iptables rules.")
    parser.add_argument('--whitelist', help="Comma-separated IPs to whitelist (won't be blocked).")
    parser.add_argument('--bpf', default="tcp", help="BPF filter for scapy (default 'tcp').")
    return parser.parse_args()


def main():
    args = parse_args()
    global WINDOW_SECONDS, THRESHOLD_PORTS, BLOCK_DURATION, BLOCK_WITH_IPTABLES, WHITELIST

    WINDOW_SECONDS = args.window
    THRESHOLD_PORTS = args.threshold
    BLOCK_DURATION = args.block_duration
    if args.no_block:
        BLOCK_WITH_IPTABLES = False
    if args.whitelist:
        WHITELIST.update([ip.strip() for ip in args.whitelist.split(",") if ip.strip()])

    dry_run = args.dry_run

    print("[*] Port Scan Defender starting")
    print(f"    interface: {args.interface}")
    print(f"    threshold distinct dst ports: {THRESHOLD_PORTS} within window {WINDOW_SECONDS}s")
    print(f"    block duration: {BLOCK_DURATION}s (blocking enabled: {BLOCK_WITH_IPTABLES and not dry_run})")
    print(f"    dry-run: {dry_run}")
    print(f"    whitelist: {WHITELIST}")

    # Start cleanup thread
    t = threading.Thread(target=cleanup_worker, daemon=True)
    t.start()

    # Choose sniff method
    try:
        if SCAPY_AVAILABLE:
            # If user passed "any" and scapy supports it, use it
            iface = args.interface
            # conf.sniff_promisc = True
            start_scapy_sniff(iface, dry_run=dry_run, bpf_filter=args.bpf)
        else:
            # Fallback: Linux raw socket on specified interface
            if sys.platform != "linux":
                print("[ERROR] Scapy not available and raw socket sniff fallback requires Linux. Install scapy or run on Linux.")
                sys.exit(1)
            start_raw_socket_sniff(args.interface, dry_run=dry_run)
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user. Exiting...")
        sys.exit(0)


if __name__ == "__main__":
    main()
