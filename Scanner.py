#!/usr/bin/env python3
"""
Network Port Scanner
Supports TCP and UDP scanning with JSON/CSV export.
"""

import socket
import json
import csv
import threading
import argparse
import sys
import time
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from typing import Optional

# ─────────────────────────────────────────────
#  Common service names for well-known ports
# ─────────────────────────────────────────────
COMMON_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP", 135: "MSRPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 162: "SNMP-Trap", 194: "IRC", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    515: "LPD", 587: "SMTP-Submission", 631: "IPP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
    2181: "ZooKeeper", 2375: "Docker", 2376: "Docker-TLS",
    3000: "Node/Rails", 3306: "MySQL", 3389: "RDP", 3690: "SVN",
    4444: "Metasploit", 5000: "Flask/UPnP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 6443: "K8s-API",
    7001: "WebLogic", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9000: "PHP-FPM", 9090: "Prometheus",
    9092: "Kafka", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB", 50000: "SAP", 50070: "Hadoop",
}

COMMON_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 194, 389,
    443, 445, 465, 587, 631, 636, 993, 995, 1080, 1433, 1521,
    1723, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379,
    7001, 8080, 8443, 8888, 9000, 9090, 9200, 27017,
]

COMMON_UDP_PORTS = [
    53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 194, 514, 520, 1194,
]


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str          # open / closed / filtered
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0


@dataclass
class ScanResult:
    target: str
    hostname: str = ""
    scan_start: str = ""
    scan_end: str = ""
    duration_sec: float = 0.0
    total_ports_scanned: int = 0
    open_ports: list = field(default_factory=list)
    results: list = field(default_factory=list)


# ─────────────────────────────────────────────
#  Scanner core
# ─────────────────────────────────────────────

def resolve_host(target: str) -> tuple[str, str]:
    """Return (ip, hostname). Raises on failure."""
    try:
        ip = socket.gethostbyname(target)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except socket.herror:
            hostname = target if target != ip else ""
        return ip, hostname
    except socket.gaierror as e:
        raise ValueError(f"Cannot resolve '{target}': {e}")


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """Try to grab a service banner via TCP."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                banner = s.recv(1024).decode("utf-8", errors="replace").strip()
                return banner[:120]
            except Exception:
                # Send a generic HTTP request for web ports
                if port in (80, 8080, 8443, 443, 3000, 5000, 8888):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(1024).decode("utf-8", errors="replace").strip()
                    return banner.split("\n")[0][:120]
    except Exception:
        pass
    return ""


def scan_tcp_port(ip: str, port: int, timeout: float, grab_banners: bool) -> PortResult:
    service = COMMON_SERVICES.get(port, "unknown")
    t0 = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            latency = (time.perf_counter() - t0) * 1000
            banner = ""
            if grab_banners:
                banner = grab_banner(ip, port, timeout)
            return PortResult(
                port=port, protocol="TCP", state="open",
                service=service, banner=banner, latency_ms=round(latency, 2)
            )
    except (ConnectionRefusedError, socket.timeout, OSError):
        latency = (time.perf_counter() - t0) * 1000
        state = "closed" if isinstance(sys.exc_info()[1], ConnectionRefusedError) else "filtered"
        return PortResult(port=port, protocol="TCP", state=state,
                          service=service, latency_ms=round(latency, 2))


def scan_udp_port(ip: str, port: int, timeout: float) -> PortResult:
    """
    UDP scanning is inherently unreliable without raw sockets.
    We send a small payload and classify based on ICMP / timeout response.
    """
    service = COMMON_SERVICES.get(port, "unknown")
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(b"\x00" * 8, (ip, port))
            try:
                data, _ = s.recvfrom(1024)
                latency = (time.perf_counter() - t0) * 1000
                return PortResult(port=port, protocol="UDP", state="open",
                                  service=service, latency_ms=round(latency, 2))
            except socket.timeout:
                latency = (time.perf_counter() - t0) * 1000
                # Timeout = open|filtered (typical UDP behaviour)
                return PortResult(port=port, protocol="UDP", state="open|filtered",
                                  service=service, latency_ms=round(latency, 2))
    except Exception as e:
        latency = (time.perf_counter() - t0) * 1000
        return PortResult(port=port, protocol="UDP", state="closed",
                          service=service, latency_ms=round(latency, 2))


def parse_port_range(port_str: str) -> list[int]:
    """Parse '22,80,100-200' into a list of ints."""
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        elif part:
            ports.append(int(part))
    return sorted(set(ports))


# ─────────────────────────────────────────────
#  Export helpers
# ─────────────────────────────────────────────

def export_json(result: ScanResult, path: str):
    data = asdict(result)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"\n  [✓] JSON saved → {path}")


def export_csv(result: ScanResult, path: str):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["target", "hostname", "port", "protocol",
                         "state", "service", "banner", "latency_ms"])
        for r in result.results:
            writer.writerow([
                result.target, result.hostname,
                r["port"], r["protocol"], r["state"],
                r["service"], r["banner"], r["latency_ms"],
            ])
    print(f"  [✓] CSV  saved → {path}")


# ─────────────────────────────────────────────
#  Pretty console output
# ─────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
RED    = "\033[31m"
CYAN   = "\033[36m"
DIM    = "\033[2m"
BLUE   = "\033[34m"


def color_state(state: str) -> str:
    if state == "open":
        return f"{GREEN}{BOLD}open{RESET}"
    if state == "open|filtered":
        return f"{YELLOW}open|filtered{RESET}"
    if state == "filtered":
        return f"{YELLOW}filtered{RESET}"
    return f"{DIM}closed{RESET}"


def print_banner_art():
    print(f"""
{CYAN}{BOLD}
  ╔══════════════════════════════════════════════╗
  ║        N E T W O R K   P O R T  S C A N     ║
  ╚══════════════════════════════════════════════╝
{RESET}""")


def print_result_table(results: list[PortResult], show_closed: bool = False):
    visible = [r for r in results if show_closed or r.state not in ("closed",)]
    if not visible:
        print(f"  {DIM}No open/filtered ports found.{RESET}")
        return

    print(f"\n  {BOLD}{'PORT':<8} {'PROTO':<6} {'STATE':<16} {'SERVICE':<18} {'LATENCY':>10}  BANNER{RESET}")
    print(f"  {'─'*8} {'─'*6} {'─'*16} {'─'*18} {'─'*10}  {'─'*30}")
    for r in visible:
        banner_short = (r.banner[:35] + "…") if len(r.banner) > 35 else r.banner
        print(
            f"  {CYAN}{r.port:<8}{RESET}"
            f"{BLUE}{r.protocol:<6}{RESET}"
            f"{color_state(r.state):<25}"
            f"{r.service:<18}"
            f"{DIM}{r.latency_ms:>8.1f}ms{RESET}  "
            f"{DIM}{banner_short}{RESET}"
        )


# ─────────────────────────────────────────────
#  Main scan orchestrator
# ─────────────────────────────────────────────

def run_scan(
    target: str,
    ports: list[int],
    protocols: list[str],
    timeout: float = 1.0,
    threads: int = 100,
    grab_banners: bool = False,
    show_closed: bool = False,
    export_json_path: Optional[str] = None,
    export_csv_path: Optional[str] = None,
    verbose: bool = False,
) -> ScanResult:

    print_banner_art()

    # Resolve target
    print(f"  {BOLD}Target   :{RESET} {target}")
    try:
        ip, hostname = resolve_host(target)
    except ValueError as e:
        print(f"  {RED}[ERROR]{RESET} {e}")
        sys.exit(1)

    print(f"  {BOLD}IP       :{RESET} {ip}")
    if hostname and hostname != target:
        print(f"  {BOLD}Hostname :{RESET} {hostname}")
    print(f"  {BOLD}Ports    :{RESET} {len(ports)} ports")
    print(f"  {BOLD}Protocols:{RESET} {', '.join(protocols)}")
    print(f"  {BOLD}Timeout  :{RESET} {timeout}s  |  Threads: {threads}")
    print(f"  {DIM}{'─'*55}{RESET}")

    scan_result = ScanResult(
        target=ip,
        hostname=hostname,
        scan_start=datetime.now().isoformat(timespec="seconds"),
    )

    all_results: list[PortResult] = []
    lock = threading.Lock()
    scanned = [0]
    total = len(ports) * len(protocols)

    def _progress():
        with lock:
            scanned[0] += 1
            pct = scanned[0] / total * 100
            bar = "█" * int(pct / 2) + "░" * (50 - int(pct / 2))
            print(f"\r  [{bar}] {pct:5.1f}%  ({scanned[0]}/{total})", end="", flush=True)

    t_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = []
        for port in ports:
            if "TCP" in protocols:
                futures.append(pool.submit(scan_tcp_port, ip, port, timeout, grab_banners))
            if "UDP" in protocols:
                futures.append(pool.submit(scan_udp_port, ip, port, timeout))

        for future in as_completed(futures):
            result = future.result()
            _progress()
            with lock:
                all_results.append(result)

    duration = time.perf_counter() - t_start
    print()  # newline after progress bar

    # Sort by port then protocol
    all_results.sort(key=lambda r: (r.port, r.protocol))

    open_ports = [r.port for r in all_results if "open" in r.state]

    scan_result.scan_end = datetime.now().isoformat(timespec="seconds")
    scan_result.duration_sec = round(duration, 2)
    scan_result.total_ports_scanned = total
    scan_result.open_ports = sorted(set(open_ports))
    scan_result.results = [asdict(r) for r in all_results]

    # ── Summary ──
    print(f"\n  {CYAN}{BOLD}SCAN COMPLETE{RESET}")
    print(f"  Duration : {duration:.2f}s")
    print(f"  Scanned  : {total} port-protocol combinations")
    print(f"  Open     : {GREEN}{BOLD}{len(scan_result.open_ports)}{RESET} ports")

    print_result_table(all_results, show_closed=show_closed)

    # ── Exports ──
    if export_json_path:
        export_json(scan_result, export_json_path)
    if export_csv_path:
        export_csv(scan_result, export_csv_path)

    return scan_result


# ─────────────────────────────────────────────
#  CLI entry point
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Network Port Scanner — TCP/UDP with export support",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python scanner.py scanme.nmap.org
  python scanner.py 192.168.1.1 -p 22,80,443,8080
  python scanner.py 10.0.0.1 -p 1-1024 --tcp --udp --banners
  python scanner.py example.com --export-json results.json --export-csv results.csv
  python scanner.py 192.168.1.0/24  (CIDR range)
        """,
    )

    parser.add_argument("target", help="Target IP, hostname, or CIDR range")
    parser.add_argument(
        "-p", "--ports",
        default="common",
        help="Ports to scan. Use 'common', '1-1024', '22,80,443', etc. (default: common)",
    )
    parser.add_argument("--tcp",      action="store_true", help="Enable TCP scan (default if neither specified)")
    parser.add_argument("--udp",      action="store_true", help="Enable UDP scan")
    parser.add_argument("--banners",  action="store_true", help="Attempt banner grabbing (TCP only)")
    parser.add_argument("--closed",   action="store_true", help="Show closed ports in output")
    parser.add_argument("--timeout",  type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--threads",  type=int,   default=100,  help="Thread pool size (default: 100)")
    parser.add_argument("--export-json", metavar="FILE", help="Export results to JSON file")
    parser.add_argument("--export-csv",  metavar="FILE", help="Export results to CSV file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    args = parser.parse_args()

    # Protocols
    protocols = []
    if args.tcp or not args.udp:
        protocols.append("TCP")
    if args.udp:
        protocols.append("UDP")

    # Ports
    if args.ports == "common":
        tcp_ports = COMMON_TCP_PORTS if "TCP" in protocols else []
        udp_ports = COMMON_UDP_PORTS if "UDP" in protocols else []
        ports = sorted(set(tcp_ports + udp_ports))
    else:
        try:
            ports = parse_port_range(args.ports)
        except ValueError:
            print(f"[ERROR] Invalid port specification: {args.ports}")
            sys.exit(1)

    # CIDR range support
    targets = []
    try:
        network = ipaddress.ip_network(args.target, strict=False)
        if network.num_addresses > 256:
            print(f"[WARN] Large CIDR range ({network.num_addresses} hosts). Scanning first 256.")
            hosts = list(network.hosts())[:256]
        else:
            hosts = list(network.hosts()) or [network.network_address]
        targets = [str(h) for h in hosts]
    except ValueError:
        targets = [args.target]

    for target in targets:
        if len(targets) > 1:
            print(f"\n{'═'*60}")
        run_scan(
            target=target,
            ports=ports,
            protocols=protocols,
            timeout=args.timeout,
            threads=args.threads,
            grab_banners=args.banners,
            show_closed=args.closed,
            export_json_path=args.export_json,
            export_csv_path=args.export_csv,
            verbose=args.verbose,
        )


if __name__ == "__main__":
    main() 