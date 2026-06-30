#!/usr/bin/env python3
"""
Basic Network Sniffer
=====================
Captures and analyzes network traffic packets.
Uses 'socket' (built-in) as primary method.
Optionally uses 'scapy' if installed.

Usage:
    sudo python3 network_sniffer.py
    sudo python3 network_sniffer.py --count 20
    sudo python3 network_sniffer.py --filter tcp
    sudo python3 network_sniffer.py --use-scapy
"""

import socket
import struct
import argparse
import sys
import time
from datetime import datetime

# ─────────────────────────────────────────────
# PROTOCOL MAPS
# ─────────────────────────────────────────────
PROTOCOL_MAP = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
}

PORT_SERVICE_MAP = {
    20: "FTP-Data",  21: "FTP",    22: "SSH",   23: "Telnet",
    25: "SMTP",      53: "DNS",    67: "DHCP",  68: "DHCP",
    80: "HTTP",     110: "POP3",  143: "IMAP", 443: "HTTPS",
   3306: "MySQL",  3389: "RDP",  5432: "PostgreSQL",
}

# ─────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────

def mac_to_str(raw_bytes):
    """Convert raw 6 bytes to human-readable MAC address."""
    return ":".join(f"{b:02x}" for b in raw_bytes)


def get_service(port):
    """Return known service name for a port, or blank."""
    return f"({PORT_SERVICE_MAP[port]})" if port in PORT_SERVICE_MAP else ""


def decode_payload(data, max_len=60):
    """Try to decode payload as UTF-8, fallback to hex."""
    try:
        text = data[:max_len].decode("utf-8", errors="strict").replace("\n", "\\n")
        return f'"{text}"'
    except Exception:
        return data[:max_len].hex()


def print_separator(char="─", width=70):
    print(char * width)


# ─────────────────────────────────────────────
# PACKET PARSERS
# ─────────────────────────────────────────────

def parse_ethernet(raw_data):
    """Parse Ethernet frame header (14 bytes)."""
    if len(raw_data) < 14:
        return None, raw_data
    dest_mac = mac_to_str(raw_data[:6])
    src_mac  = mac_to_str(raw_data[6:12])
    eth_type = struct.unpack("!H", raw_data[12:14])[0]
    return {
        "dest_mac": dest_mac,
        "src_mac":  src_mac,
        "eth_type": eth_type,
    }, raw_data[14:]


def parse_ipv4(raw_data):
    """Parse IPv4 header."""
    if len(raw_data) < 20:
        return None, raw_data
    version_ihl = raw_data[0]
    ihl = (version_ihl & 0x0F) * 4          # header length in bytes
    ttl, proto = raw_data[8], raw_data[9]
    src_ip  = socket.inet_ntoa(raw_data[12:16])
    dest_ip = socket.inet_ntoa(raw_data[16:20])
    return {
        "src_ip":  src_ip,
        "dest_ip": dest_ip,
        "ttl":     ttl,
        "proto":   proto,
        "proto_name": PROTOCOL_MAP.get(proto, f"UNKNOWN({proto})"),
    }, raw_data[ihl:]


def parse_tcp(raw_data):
    """Parse TCP segment header."""
    if len(raw_data) < 20:
        return None, raw_data
    src_port, dest_port, seq, ack, offset_flags = struct.unpack(
        "!HHLLH", raw_data[:14]
    )
    offset = (offset_flags >> 12) * 4
    flags_raw = offset_flags & 0x1FF
    flags = {
        "FIN": bool(flags_raw & 0x001),
        "SYN": bool(flags_raw & 0x002),
        "RST": bool(flags_raw & 0x004),
        "PSH": bool(flags_raw & 0x008),
        "ACK": bool(flags_raw & 0x010),
        "URG": bool(flags_raw & 0x020),
    }
    active_flags = [f for f, v in flags.items() if v]
    return {
        "src_port":  src_port,
        "dest_port": dest_port,
        "seq":       seq,
        "ack":       ack,
        "flags":     active_flags,
    }, raw_data[offset:]


def parse_udp(raw_data):
    """Parse UDP datagram header."""
    if len(raw_data) < 8:
        return None, raw_data
    src_port, dest_port, length = struct.unpack("!HHH", raw_data[:6])
    return {
        "src_port":  src_port,
        "dest_port": dest_port,
        "length":    length,
    }, raw_data[8:]


def parse_icmp(raw_data):
    """Parse ICMP message."""
    if len(raw_data) < 4:
        return None, raw_data
    icmp_type, code = raw_data[0], raw_data[1]
    type_names = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable",
                  11: "Time Exceeded", 5: "Redirect"}
    return {
        "type":      icmp_type,
        "type_name": type_names.get(icmp_type, f"Type {icmp_type}"),
        "code":      code,
    }, raw_data[4:]


# ─────────────────────────────────────────────
# DISPLAY
# ─────────────────────────────────────────────

def display_packet(pkt_num, ip, transport, payload, proto_name):
    """Print a nicely formatted packet summary."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print_separator()
    print(f"  Packet #{pkt_num:<4}  [{ts}]  Protocol: {proto_name}")
    print_separator()

    # IP layer
    print(f"  {'IP':<8}  {ip['src_ip']:<16} → {ip['dest_ip']:<16}  TTL={ip['ttl']}")

    # Transport layer
    if transport:
        if proto_name == "TCP":
            sp, dp = transport["src_port"], transport["dest_port"]
            flags  = ",".join(transport["flags"]) or "—"
            print(f"  {'TCP':<8}  Port {sp:<6}{get_service(sp):<14} → "
                  f"Port {dp:<6}{get_service(dp):<14}  Flags=[{flags}]")
        elif proto_name == "UDP":
            sp, dp = transport["src_port"], transport["dest_port"]
            print(f"  {'UDP':<8}  Port {sp:<6}{get_service(sp):<14} → "
                  f"Port {dp:<6}{get_service(dp):<14}  Len={transport['length']}")
        elif proto_name == "ICMP":
            print(f"  {'ICMP':<8}  {transport['type_name']}  (code={transport['code']})")

    # Payload
    if payload:
        print(f"  {'Payload':<8}  {len(payload)} bytes → {decode_payload(payload)}")
    print()


# ─────────────────────────────────────────────
# SNIFFER — RAW SOCKET METHOD
# ─────────────────────────────────────────────

def sniff_raw(packet_count=0, filter_proto=None):
    """
    Capture packets using raw sockets (no external library needed).
    Requires root/admin privileges.
    """
    print("\n[*] Starting Raw Socket Sniffer...")
    print(f"[*] Filter: {filter_proto.upper() if filter_proto else 'ALL'}")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        # AF_PACKET captures all Ethernet frames (Linux only)
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except AttributeError:
        # Windows fallback — captures IP layer only
        print("[!] AF_PACKET not available (Windows). Using IP-level raw socket.")
        conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        conn.bind((socket.gethostbyname(socket.gethostname()), 0))
        conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    stats = {"total": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    pkt_num = 0

    try:
        while True:
            raw_data, _ = conn.recvfrom(65535)
            stats["total"] += 1

            # Parse Ethernet
            eth, ip_data = parse_ethernet(raw_data)
            if eth is None or eth["eth_type"] != 0x0800:   # only IPv4
                continue

            # Parse IP
            ip, transport_data = parse_ipv4(ip_data)
            if ip is None:
                continue

            proto_name = ip["proto_name"]

            # Apply protocol filter
            if filter_proto and proto_name.lower() != filter_proto.lower():
                continue

            # Parse transport layer
            transport = None
            payload   = transport_data

            if ip["proto"] == 6:    # TCP
                transport, payload = parse_tcp(transport_data)
                stats["TCP"] += 1
            elif ip["proto"] == 17: # UDP
                transport, payload = parse_udp(transport_data)
                stats["UDP"] += 1
            elif ip["proto"] == 1:  # ICMP
                transport, payload = parse_icmp(transport_data)
                stats["ICMP"] += 1
            else:
                stats["OTHER"] += 1

            pkt_num += 1
            display_packet(pkt_num, ip, transport, payload, proto_name)

            if packet_count and pkt_num >= packet_count:
                break

    except KeyboardInterrupt:
        pass
    finally:
        conn.close()
        print_separator("═")
        print("  CAPTURE SUMMARY")
        print_separator("═")
        print(f"  Total packets captured : {stats['total']}")
        print(f"  TCP   : {stats['TCP']}")
        print(f"  UDP   : {stats['UDP']}")
        print(f"  ICMP  : {stats['ICMP']}")
        print(f"  Other : {stats['OTHER']}")
        print_separator("═")


# ─────────────────────────────────────────────
# SNIFFER — SCAPY METHOD (optional)
# ─────────────────────────────────────────────

def sniff_scapy(packet_count=0, filter_proto=None):
    """Capture packets using Scapy (pip install scapy)."""
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    except ImportError:
        print("[!] Scapy not installed. Run: pip install scapy")
        sys.exit(1)

    pkt_num = [0]
    bpf_filter = filter_proto.lower() if filter_proto else None

    def process(pkt):
        if not pkt.haslayer(IP):
            return
        pkt_num[0] += 1
        ip = pkt[IP]

        ip_info = {
            "src_ip":  ip.src,
            "dest_ip": ip.dst,
            "ttl":     ip.ttl,
            "proto":   ip.proto,
            "proto_name": PROTOCOL_MAP.get(ip.proto, f"UNKNOWN({ip.proto})"),
        }

        transport = None
        payload   = b""

        if pkt.haslayer(TCP):
            t = pkt[TCP]
            flags = []
            for f in ["F","S","R","P","A","U"]:
                if f in str(t.flags): flags.append(
                    {"F":"FIN","S":"SYN","R":"RST","P":"PSH","A":"ACK","U":"URG"}[f])
            transport = {
                "src_port":  t.sport, "dest_port": t.dport,
                "seq": t.seq, "ack": t.ack, "flags": flags,
            }
            if pkt.haslayer(Raw): payload = bytes(pkt[Raw])
        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            transport = {"src_port": u.sport, "dest_port": u.dport, "length": u.len}
            if pkt.haslayer(Raw): payload = bytes(pkt[Raw])
        elif pkt.haslayer(ICMP):
            i = pkt[ICMP]
            transport = {"type": i.type, "type_name": f"Type {i.type}", "code": i.code}

        display_packet(pkt_num[0], ip_info, transport, payload, ip_info["proto_name"])

    print(f"\n[*] Starting Scapy Sniffer  |  Filter: {bpf_filter or 'ALL'}")
    print("[*] Press Ctrl+C to stop.\n")
    sniff(
        filter=bpf_filter,
        prn=process,
        count=packet_count or 0,
        store=False,
    )


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer — captures and analyzes packets"
    )
    parser.add_argument("--count",     type=int, default=0,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("--filter",    type=str, default=None,
                        choices=["tcp","udp","icmp"],
                        help="Filter by protocol")
    parser.add_argument("--use-scapy", action="store_true",
                        help="Use Scapy instead of raw sockets")
    args = parser.parse_args()

    print("=" * 70)
    print("          BASIC NETWORK SNIFFER")
    print("=" * 70)
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Mode    : {'Scapy' if args.use_scapy else 'Raw Socket'}")
    print("=" * 70)

    if args.use_scapy:
        sniff_scapy(args.count, args.filter)
    else:
        sniff_raw(args.count, args.filter)


if __name__ == "__main__":
    main()
