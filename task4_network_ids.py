#!/usr/bin/env python3
"""
Task 4: Network Intrusion Detection System (IDS)
CodeAlpha Cybersecurity Internship
Description: Monitors network traffic for suspicious patterns and potential
             threats, logs alerts, and provides a dashboard summary.
"""

import socket
import struct
import time
import os
import json
from datetime import datetime
from collections import defaultdict

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────

CONFIG = {
    "log_file": "ids_alerts.log",
    "port_scan_threshold": 10,       # ports hit within time window
    "port_scan_window": 5,           # seconds
    "syn_flood_threshold": 50,       # SYN packets per second per source
    "icmp_flood_threshold": 20,      # ICMP packets per second per source
    "max_packets": 200,              # total packets to capture (demo)
}

# ─────────────────────────────────────────────
# KNOWN SUSPICIOUS PORTS (commonly targeted)
# ─────────────────────────────────────────────

SUSPICIOUS_PORTS = {
    22:    "SSH",
    23:    "Telnet (plaintext)",
    3389:  "RDP (Remote Desktop)",
    445:   "SMB (EternalBlue target)",
    1433:  "MSSQL",
    3306:  "MySQL",
    6379:  "Redis (often exposed)",
    27017: "MongoDB (often exposed)",
    4444:  "Metasploit default shell",
    31337: "Back Orifice / Elite port",
    8080:  "HTTP Alt / Proxy",
    9200:  "Elasticsearch (often exposed)",
}

# ─────────────────────────────────────────────
# ALERT SYSTEM
# ─────────────────────────────────────────────

class Alert:
    def __init__(self, severity, alert_type, src_ip, dst_ip, detail):
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.severity  = severity     # CRITICAL / HIGH / MEDIUM / INFO
        self.type      = alert_type
        self.src_ip    = src_ip
        self.dst_ip    = dst_ip
        self.detail    = detail

    def __str__(self):
        icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "INFO": "🔵"}
        icon = icons.get(self.severity, "⚪")
        return (f"[{self.timestamp}] {icon} [{self.severity}] {self.type}\n"
                f"    SRC: {self.src_ip}  →  DST: {self.dst_ip}\n"
                f"    {self.detail}")

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "severity":  self.severity,
            "type":      self.type,
            "src_ip":    self.src_ip,
            "dst_ip":    self.dst_ip,
            "detail":    self.detail,
        }


# ─────────────────────────────────────────────
# IDS ENGINE
# ─────────────────────────────────────────────

class IntrusionDetectionSystem:
    def __init__(self):
        self.alerts           = []
        self.packet_count     = 0
        self.syn_tracker      = defaultdict(list)     # src_ip → [timestamps]
        self.icmp_tracker     = defaultdict(list)
        self.port_tracker     = defaultdict(lambda: defaultdict(list))  # src→dst→[ports]
        self.stats            = defaultdict(int)

    def log_alert(self, alert: Alert):
        self.alerts.append(alert)
        print(alert)
        with open(CONFIG["log_file"], "a") as f:
            f.write(json.dumps(alert.to_dict()) + "\n")

    # ── Parsers ────────────────────────────────

    @staticmethod
    def parse_ip(raw):
        try:
            ihl = (raw[0] & 0xF) * 4
            proto = raw[9]
            src = socket.inet_ntoa(raw[12:16])
            dst = socket.inet_ntoa(raw[16:20])
            payload = raw[ihl:]
            return proto, src, dst, payload
        except Exception:
            return None, None, None, b""

    @staticmethod
    def parse_tcp(payload):
        try:
            src_port, dst_port = struct.unpack("!HH", payload[:4])
            data_offset = (payload[12] >> 4) * 4
            flags = payload[13]
            syn = (flags >> 1) & 1
            ack = (flags >> 4) & 1
            fin = flags & 1
            rst = (flags >> 2) & 1
            return src_port, dst_port, syn, ack, fin, rst
        except Exception:
            return 0, 0, 0, 0, 0, 0

    @staticmethod
    def parse_udp(payload):
        try:
            src_port, dst_port = struct.unpack("!HH", payload[:4])
            return src_port, dst_port
        except Exception:
            return 0, 0

    @staticmethod
    def parse_icmp(payload):
        try:
            icmp_type, code = struct.unpack("!BB", payload[:2])
            return icmp_type, code
        except Exception:
            return 0, 0

    # ── Detection Rules ────────────────────────

    def _prune(self, lst, window):
        now = time.time()
        return [t for t in lst if now - t < window]

    def check_syn_flood(self, src_ip, dst_ip):
        now = time.time()
        self.syn_tracker[src_ip].append(now)
        self.syn_tracker[src_ip] = self._prune(self.syn_tracker[src_ip], 1)
        count = len(self.syn_tracker[src_ip])
        if count >= CONFIG["syn_flood_threshold"]:
            self.log_alert(Alert(
                "CRITICAL", "SYN FLOOD DETECTED", src_ip, dst_ip,
                f"SYN rate: {count} packets/sec — possible DDoS attack"
            ))

    def check_icmp_flood(self, src_ip, dst_ip):
        now = time.time()
        self.icmp_tracker[src_ip].append(now)
        self.icmp_tracker[src_ip] = self._prune(self.icmp_tracker[src_ip], 1)
        count = len(self.icmp_tracker[src_ip])
        if count >= CONFIG["icmp_flood_threshold"]:
            self.log_alert(Alert(
                "HIGH", "ICMP FLOOD / PING FLOOD", src_ip, dst_ip,
                f"ICMP rate: {count} packets/sec — possible ping flood"
            ))

    def check_port_scan(self, src_ip, dst_ip, dst_port):
        now = time.time()
        self.port_tracker[src_ip][dst_ip].append((now, dst_port))
        self.port_tracker[src_ip][dst_ip] = [
            (t, p) for t, p in self.port_tracker[src_ip][dst_ip]
            if now - t < CONFIG["port_scan_window"]
        ]
        unique_ports = set(p for _, p in self.port_tracker[src_ip][dst_ip])
        if len(unique_ports) >= CONFIG["port_scan_threshold"]:
            self.log_alert(Alert(
                "HIGH", "PORT SCAN DETECTED", src_ip, dst_ip,
                f"Scanned {len(unique_ports)} unique ports in {CONFIG['port_scan_window']}s — "
                f"ports: {sorted(list(unique_ports))[:10]}..."
            ))
            # Reset to avoid alert spam
            self.port_tracker[src_ip][dst_ip] = []

    def check_suspicious_port(self, src_ip, dst_ip, dst_port):
        if dst_port in SUSPICIOUS_PORTS:
            self.log_alert(Alert(
                "MEDIUM", "SUSPICIOUS PORT ACCESS", src_ip, dst_ip,
                f"Connection to port {dst_port} ({SUSPICIOUS_PORTS[dst_port]}) — monitor closely"
            ))

    def check_null_xmas_scan(self, src_ip, dst_ip, syn, fin, ack, rst, src_port, dst_port):
        # NULL scan: all flags 0
        if syn == 0 and fin == 0 and ack == 0 and rst == 0:
            self.log_alert(Alert(
                "HIGH", "NULL SCAN DETECTED", src_ip, dst_ip,
                f"TCP NULL scan on port {dst_port} — stealth recon technique"
            ))
        # XMAS scan: FIN+PSH+URG (simplified: fin=1, no syn)
        if fin == 1 and syn == 0:
            self.log_alert(Alert(
                "HIGH", "XMAS / FIN SCAN DETECTED", src_ip, dst_ip,
                f"TCP FIN/XMAS scan on port {dst_port} — firewall evasion attempt"
            ))

    # ── Main Packet Processor ──────────────────

    def process_packet(self, raw_data):
        self.packet_count += 1

        # Parse Ethernet → get IP payload (skip 14-byte Ethernet header)
        if len(raw_data) < 34:
            return
        ip_data = raw_data[14:]

        proto, src_ip, dst_ip, payload = self.parse_ip(ip_data)
        if not src_ip:
            return

        # ── TCP ──
        if proto == 6 and len(payload) >= 20:
            src_port, dst_port, syn, ack, fin, rst = self.parse_tcp(payload)
            self.stats["tcp"] += 1

            if syn and not ack:
                self.stats["syn"] += 1
                self.check_syn_flood(src_ip, dst_ip)

            self.check_port_scan(src_ip, dst_ip, dst_port)
            self.check_suspicious_port(src_ip, dst_ip, dst_port)
            self.check_null_xmas_scan(src_ip, dst_ip, syn, fin, ack, rst, src_port, dst_port)

        # ── ICMP ──
        elif proto == 1 and len(payload) >= 4:
            icmp_type, code = self.parse_icmp(payload)
            self.stats["icmp"] += 1
            if icmp_type == 8:  # Echo Request
                self.check_icmp_flood(src_ip, dst_ip)

        # ── UDP ──
        elif proto == 17 and len(payload) >= 8:
            src_port, dst_port = self.parse_udp(payload)
            self.stats["udp"] += 1
            self.check_suspicious_port(src_ip, dst_ip, dst_port)

    # ── Dashboard ──────────────────────────────

    def print_dashboard(self):
        print("\n" + "=" * 70)
        print("  CodeAlpha IDS — Session Dashboard")
        print("=" * 70)
        print(f"  Packets Captured : {self.packet_count}")
        print(f"  TCP              : {self.stats['tcp']}")
        print(f"  UDP              : {self.stats['udp']}")
        print(f"  ICMP             : {self.stats['icmp']}")
        print(f"  SYN Packets      : {self.stats['syn']}")
        print(f"\n  Total Alerts     : {len(self.alerts)}")

        severity_counts = defaultdict(int)
        for a in self.alerts:
            severity_counts[a.severity] += 1

        print(f"  🔴 CRITICAL  : {severity_counts['CRITICAL']}")
        print(f"  🟠 HIGH      : {severity_counts['HIGH']}")
        print(f"  🟡 MEDIUM    : {severity_counts['MEDIUM']}")
        print(f"  🔵 INFO      : {severity_counts['INFO']}")
        print(f"\n  Alert log saved → {CONFIG['log_file']}")
        print("=" * 70)

    # ── Start Sniffing ─────────────────────────

    def start(self):
        print("=" * 70)
        print("  CodeAlpha — Network Intrusion Detection System")
        print("  Task 4 | Cybersecurity Internship")
        print("=" * 70)
        print(f"[*] Starting IDS — monitoring {CONFIG['max_packets']} packets...\n")

        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        except PermissionError:
            print("[!] Permission denied. Run as root: sudo python3 task4_network_ids.py")
            return
        except AttributeError:
            print("[!] AF_PACKET not supported on this OS (Linux only).")
            return

        try:
            while self.packet_count < CONFIG["max_packets"]:
                raw_data, _ = sock.recvfrom(65536)
                self.process_packet(raw_data)
        except KeyboardInterrupt:
            print("\n[!] Interrupted by user.")
        finally:
            sock.close()
            self.print_dashboard()


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    ids = IntrusionDetectionSystem()
    ids.start()
