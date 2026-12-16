"""Modul 27, 28, 29: Identifikasi Perangkat LAN, Live LAN Watcher, dan ARP Guard (Defensif)."""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from rich import box
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import (
    build_mdns_query,
    choose_interface,
    get_network_topology,
    guess_device_category,
    ip_sort_key,
    lookup_oui_vendor,
    normalize_mac,
    parse_dns_response_packet,
    query_netbios_name,
    read_arp_neighbors,
    require_binaries,
    resolve_local_ptr,
    run_arping,
    select_subnet_target,
    start_scapy_sniffer,
)
from cctvtools.utils.nmap_parser import NmapExecutionError, parse_nmap_hosts, run_nmap_xml
from cctvtools.utils.session import HostRecord, SessionState
from cctvtools.utils.ui import (
    console,
    prompt_confirm,
    prompt_int,
    prompt_text,
    show_error,
    show_module_header,
    show_success,
    show_warning,
    status_badge,
)

MDNS_MULTICAST_IP = "224.0.0.251"
MDNS_PORT = 5353
MDNS_BROWSE_SERVICES: tuple[str, ...] = (
    "_workstation._tcp.local",
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_companion-link._tcp.local",
    "_homekit._tcp.local",
    "_http._tcp.local",
    "_rtsp._tcp.local",
)


@dataclass
class MdnsHostMeta:
    """Metadata hasil discovery mDNS untuk satu alamat IP."""

    hostname: str = ""
    services: list[str] = field(default_factory=list)
    txt_hints: list[str] = field(default_factory=list)


@dataclass
class LANWatchEntry:
    """Status perangkat dalam sesi pemantauan LAN secara berkala."""

    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    status: str = "BARU"
    first_seen: str = ""
    last_seen: str = ""
    seen_count: int = 1
    prev_mac: str = ""


@dataclass
class ArpAlert:
    """Agregasi peringatan anomali ARP pasif (tanpa banjir log)."""

    kind: str
    ip: str
    mac: str
    detail: str
    count: int = 1
    first_seen: str = ""
    last_seen: str = ""


class ArpGuardMonitor:
    """Detektor anomali ARP pasif berbasis baseline IP->MAC & deteksi burst reply."""

    def __init__(
        self,
        gateway_ip: Optional[str] = None,
        initial_bindings: Optional[dict[str, str]] = None,
        burst_threshold: int = 10,
        burst_window_sec: float = 5.0,
    ) -> None:
        self.gateway_ip = gateway_ip or None
        self.ip_to_mac: dict[str, str] = {}
        for ip, mac in (initial_bindings or {}).items():
            norm = normalize_mac(mac)
            if ip and norm:
                self.ip_to_mac[ip] = norm
        self.burst_threshold = burst_threshold
        self.burst_window_sec = burst_window_sec
        self.reply_times: dict[str, deque[float]] = defaultdict(deque)
        self.alerts: dict[tuple[str, str, str], ArpAlert] = {}
        self.total_packets: int = 0
        self.total_replies: int = 0

    def process_arp_event(
        self,
        op: int,
        src_ip: str,
        src_mac: str,
        now: Optional[float] = None,
        timestamp_str: Optional[str] = None,
    ) -> Optional[ArpAlert]:
        """Analisis satu frame ARP secara pasif dan kembalikan ArpAlert bila ada anomali."""
        ts = now if now is not None else time.monotonic()
        ts_label = timestamp_str or datetime.now().strftime("%H:%M:%S")
        mac = normalize_mac(src_mac)
        if not mac or mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return None
        if not src_ip or src_ip == "0.0.0.0":
            return None

        self.total_packets += 1
        triggered: Optional[ArpAlert] = None

        if op == 2:
            self.total_replies += 1
            dq = self.reply_times[mac]
            dq.append(ts)
            while dq and (ts - dq[0]) > self.burst_window_sec:
                dq.popleft()
            if len(dq) >= self.burst_threshold:
                triggered = self._record_alert(
                    "ARP_REPLY_BURST",
                    src_ip,
                    mac,
                    f"{len(dq)} ARP reply dalam {self.burst_window_sec:.0f}s",
                    ts_label,
                )

        known_mac = self.ip_to_mac.get(src_ip)
        if known_mac is None:
            self.ip_to_mac[src_ip] = mac
            return triggered

        if known_mac != mac:
            if self.gateway_ip and src_ip == self.gateway_ip:
                return self._record_alert(
                    "GATEWAY_SPOOF",
                    src_ip,
                    mac,
                    f"MAC Gateway berubah ({known_mac} -> {mac})",
                    ts_label,
                )
            return self._record_alert(
                "ARP_FLIP",
                src_ip,
                mac,
                f"Konflik/perubahan MAC ({known_mac} -> {mac})",
                ts_label,
            )

        return triggered

    def _record_alert(
        self,
        kind: str,
        ip: str,
        mac: str,
        detail: str,
        ts_label: str,
    ) -> ArpAlert:
        key = (kind, ip, mac)
        existing = self.alerts.get(key)
        if existing is not None:
            existing.count += 1
            existing.last_seen = ts_label
            existing.detail = detail
            return existing
        alert = ArpAlert(
            kind=kind,
            ip=ip,
            mac=mac,
            detail=detail,
            count=1,
            first_seen=ts_label,
            last_seen=ts_label,
        )
        self.alerts[key] = alert
        return alert


def discover_mdns_hosts(
    local_ip: Optional[str] = None,
    target_ips: Optional[list[str]] = None,
    listen_sec: float = 1.6,
) -> dict[str, MdnsHostMeta]:
    """Kirim query mDNS service browse & reverse PTR, lalu petakan hasil per IP."""
    meta_by_ip: dict[str, MdnsHostMeta] = {}
    name_to_ips: dict[str, set[str]] = defaultdict(set)
    ptr_records: list[tuple[str, str]] = []
    srv_records: list[tuple[str, str]] = []
    txt_records: list[tuple[str, str]] = []

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", 0))
        except OSError:
            return meta_by_ip
        if local_ip:
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            except OSError:
                pass
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(0.25)

        query_names = list(MDNS_BROWSE_SERVICES)
        for ip in (target_ips or [])[:32]:
            try:
                rev = ipaddress.IPv4Address(ip).reverse_pointer
                query_names.append(rev)
            except ValueError:
                continue

        # Pecah query per batch kecil agar tetap di bawah MTU Ethernet
        for i in range(0, len(query_names), 8):
            pkt = build_mdns_query(query_names[i : i + 8], qtype=12, unicast_response=True)
            try:
                sock.sendto(pkt, (MDNS_MULTICAST_IP, MDNS_PORT))
            except OSError:
                break

        deadline = time.monotonic() + listen_sec
        while time.monotonic() < deadline:
            try:
                data, (sender_ip, _) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = parse_dns_response_packet(data)
            for rec in parsed["A"]:
                name = rec["name"].rstrip(".")
                ip = rec["ip"]
                name_to_ips[name.lower()].add(ip)
                entry = meta_by_ip.setdefault(ip, MdnsHostMeta())
                if name and not entry.hostname:
                    entry.hostname = name
            for rec in parsed["PTR"]:
                ptr_records.append((rec["name"].rstrip("."), rec["target"].rstrip(".")))
            for rec in parsed["SRV"]:
                srv_records.append((rec["name"].rstrip("."), rec["target"].rstrip(".")))
            for rec in parsed["TXT"]:
                txt_records.append((rec["name"].rstrip("."), rec["txt"]))

            # Fallback: bila pengirim membalas dari IP target langsung
            if sender_ip and (parsed["PTR"] or parsed["SRV"] or parsed["TXT"]) and sender_ip not in meta_by_ip:
                meta_by_ip.setdefault(sender_ip, MdnsHostMeta())
    finally:
        sock.close()

    # Tautkan SRV target -> IP
    instance_to_ips: dict[str, set[str]] = defaultdict(set)
    for inst_name, srv_target in srv_records:
        ips = name_to_ips.get(srv_target.lower(), set())
        if ips:
            instance_to_ips[inst_name.lower()].update(ips)
            for ip in ips:
                entry = meta_by_ip.setdefault(ip, MdnsHostMeta())
                if srv_target and not entry.hostname:
                    entry.hostname = srv_target

    for qname, target in ptr_records:
        if qname.lower().endswith(".in-addr.arpa"):
            parts = qname.split(".")
            if len(parts) >= 4 and all(p.isdigit() for p in parts[:4]):
                rev_ip = ".".join(reversed(parts[:4]))
                entry = meta_by_ip.setdefault(rev_ip, MdnsHostMeta())
                if target and not entry.hostname:
                    entry.hostname = target
        else:
            ips = instance_to_ips.get(target.lower()) or name_to_ips.get(target.lower(), set())
            svc_tag = qname.split("._tcp")[0].split("._udp")[0]
            for ip in ips:
                entry = meta_by_ip.setdefault(ip, MdnsHostMeta())
                if svc_tag and svc_tag not in entry.services:
                    entry.services.append(svc_tag)

    for inst_name, txt in txt_records:
        for ip in instance_to_ips.get(inst_name.lower(), set()):
            entry = meta_by_ip.setdefault(ip, MdnsHostMeta())
            if txt and len(entry.txt_hints) < 2:
                entry.txt_hints.append(txt[:60])

    return meta_by_ip


def _reverse_dns_ptr(ip: str) -> str:
    """Resolve PTR DNS lokal secara thread-safe bila tersedia."""
    return resolve_local_ptr(ip, timeout=0.4)


def _discover_subnet_hosts(
    target_subnet: str,
    is_local: bool,
    iface_name: Optional[str] = None,
    status_text: str = "",
) -> list[HostRecord]:
    """Temukan host aktif pada subnet via nmap dan gabungkan dengan tabel ARP kernel."""
    nmap_args = (
        ["-sn", "-PR", target_subnet]
        if is_local
        else ["-sn", "-PE", "-PS80,443,554,8000,37777", target_subnet]
    )
    hosts: list[HostRecord] = []
    try:
        root = run_nmap_xml(
            nmap_args,
            status_text=status_text or f"Memindai host aktif di {target_subnet}...",
            show_spinner=bool(status_text),
        )
        hosts = parse_nmap_hosts(root, source="lan_discovery")
    except NmapExecutionError:
        if not is_local:
            raise

    if is_local:
        net = ipaddress.IPv4Network(target_subnet, strict=False)
        by_ip: dict[str, HostRecord] = {h.ip: h for h in hosts}
        for neigh in read_arp_neighbors(iface_name):
            try:
                ip_obj = ipaddress.IPv4Address(neigh["ip"])
            except ValueError:
                continue
            if ip_obj not in net:
                continue
            mac = neigh["mac"]
            if not mac or "FAILED" in neigh["state"].upper():
                continue
            if neigh["ip"] not in by_ip:
                by_ip[neigh["ip"]] = HostRecord(
                    ip=neigh["ip"],
                    mac=mac,
                    vendor=lookup_oui_vendor(mac),
                    source="arp_cache",
                )
            elif not by_ip[neigh["ip"]].mac:
                by_ip[neigh["ip"]].mac = mac
                by_ip[neigh["ip"]].vendor = lookup_oui_vendor(mac)
        hosts = sorted(by_ip.values(), key=lambda h: ip_sort_key(h.ip))
    return hosts


def _enrich_lan_host(
    host: HostRecord,
    mdns_map: dict[str, MdnsHostMeta],
) -> tuple[HostRecord, str, list[str]]:
    """Lengkapi informasi MAC, OUI Vendor, NetBIOS, mDNS, PTR, dan kategori host."""
    nb = query_netbios_name(host.ip, timeout=0.5) or {}
    if not host.mac and nb.get("mac"):
        host.mac = nb["mac"]
    if host.mac and not host.vendor:
        host.vendor = lookup_oui_vendor(host.mac)

    mdns_meta = mdns_map.get(host.ip, MdnsHostMeta())
    hostname = host.hostname or nb.get("hostname", "") or mdns_meta.hostname or _reverse_dns_ptr(host.ip)
    host.hostname = hostname

    hint_parts: list[str] = []
    if nb.get("workgroup"):
        hint_parts.append(f"WG:{nb['workgroup']}")
    if mdns_meta.services:
        hint_parts.append("mDNS:" + ",".join(mdns_meta.services[:3]))
    if mdns_meta.txt_hints:
        hint_parts.append(mdns_meta.txt_hints[0])
    if hint_parts:
        joined_hints = " | ".join(hint_parts)
        if not host.device_hint:
            host.device_hint = joined_hints
        elif host.hostname and host.device_hint.strip() == host.hostname.strip():
            host.device_hint = joined_hints
        elif joined_hints not in host.device_hint:
            host.device_hint = f"{host.device_hint} | {joined_hints}"

    category = guess_device_category(
        vendor=host.vendor,
        hostname=host.hostname,
        mdns_services=mdns_meta.services,
        device_hint=host.device_hint,
        ports=host.ports,
    )
    if category == "CCTV / NVR":
        host.is_cctv = True
    return host, category, mdns_meta.services


def run_lan_device_identifier(
    session: SessionState,
    target_cidr: Optional[str] = None,
) -> None:
    """Modul 27: Identifikasi Perangkat LAN lengkap (OUI Offline + mDNS + NetBIOS + PTR)."""
    show_module_header(
        "Modul 27: Identifikasi Perangkat LAN (OUI + mDNS + NetBIOS)",
        "Mengidentifikasi merek (OUI), hostname NetBIOS/mDNS, dan kategori semua perangkat satu segmen",
    )
    if not require_binaries("nmap", "ip"):
        return

    topo = get_network_topology()
    try:
        target_subnet, is_local, iface_name = select_subnet_target(
            session, topo=topo, explicit_cidr=target_cidr
        )
    except ValueError as exc:
        show_error(f"Format CIDR tidak valid: {exc}")
        return

    try:
        hosts = _discover_subnet_hosts(
            target_subnet,
            is_local=is_local,
            iface_name=iface_name,
            status_text=f"Memindai host aktif pada {target_subnet}...",
        )
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    if not hosts:
        show_warning(f"Tidak ada perangkat aktif ditemukan di {target_subnet}.")
        return

    local_ip: Optional[str] = None
    if iface_name:
        iface_obj = topo.get_interface(iface_name)
        if iface_obj:
            local_ip = iface_obj.primary_ip

    with console.status("[cyan]Menjalankan fingerprinting mDNS, NetBIOS (UDP 137), & OUI...[/cyan]"):
        mdns_map = discover_mdns_hosts(
            local_ip=local_ip,
            target_ips=[h.ip for h in hosts],
            listen_sec=1.5,
        )
        enriched: list[tuple[HostRecord, str, list[str]]] = []
        with ThreadPoolExecutor(max_workers=16) as pool:
            for item in pool.map(lambda h: _enrich_lan_host(h, mdns_map), hosts):
                enriched.append(item)

    enriched.sort(key=lambda item: ip_sort_key(item[0].ip))
    session.update_hosts([item[0] for item in enriched], subnet=target_subnet)

    gw_ip = topo.default_gateway or ""
    table = Table(title=f"Identifikasi Perangkat LAN ({len(enriched)} host di {target_subnet})", box=box.ROUNDED)
    table.add_column("Kategori", style="magenta")
    table.add_column("IP Address", style="bold cyan")
    table.add_column("MAC Address")
    table.add_column("Vendor (OUI)")
    table.add_column("Hostname (mDNS/NetBIOS)")
    table.add_column("Detail Layanan")

    export_rows: list[list[str]] = []
    for host, category, _ in enriched:
        if host.ip == gw_ip:
            category_display = "Gateway / Router"
        else:
            category_display = category
        ip_disp = f"{host.ip} [yellow](GW)[/yellow]" if host.ip == gw_ip else host.ip
        table.add_row(
            category_display,
            ip_disp,
            host.mac or "-",
            host.vendor or "-",
            host.hostname or "-",
            host.device_hint or "-",
        )
        export_rows.append(
            [
                category_display,
                host.ip,
                host.mac or "-",
                host.vendor or "-",
                host.hostname or "-",
                host.device_hint or "-",
            ]
        )

    console.print()
    console.print(table)
    export_report(
        module_name="lan_identifier",
        target=target_subnet,
        headers=["Kategori", "IP", "MAC", "Vendor_OUI", "Hostname", "Detail_Layanan"],
        rows=export_rows,
        summary_lines=[
            f"Target Subnet: {target_subnet}",
            f"Interface: {iface_name or '-'}",
            f"Total Perangkat Teridentifikasi: {len(enriched)}",
        ],
        title="Identifikasi Perangkat LAN",
        session=session,
    )


def reconcile_lan_snapshot(
    tracked: dict[str, LANWatchEntry],
    current_hosts: list[HostRecord],
    timestamp_str: Optional[str] = None,
) -> dict[str, LANWatchEntry]:
    """Rekonsiliasi snapshot scan terbaru ke tabel status Live LAN Watcher."""
    now_label = timestamp_str or datetime.now().strftime("%H:%M:%S")
    is_initial = len(tracked) == 0
    seen_ips: set[str] = set()

    for host in current_hosts:
        seen_ips.add(host.ip)
        existing = tracked.get(host.ip)
        mac_norm = normalize_mac(host.mac) or host.mac
        if existing is None:
            tracked[host.ip] = LANWatchEntry(
                ip=host.ip,
                mac=mac_norm,
                vendor=host.vendor or (lookup_oui_vendor(mac_norm) if mac_norm else ""),
                hostname=host.hostname,
                status="ONLINE" if is_initial else "BARU",
                first_seen=now_label,
                last_seen=now_label,
                seen_count=1,
            )
            continue

        if mac_norm and existing.mac and mac_norm != existing.mac:
            existing.prev_mac = existing.mac
            existing.mac = mac_norm
            existing.vendor = host.vendor or lookup_oui_vendor(mac_norm) or existing.vendor
            existing.status = "MAC BERUBAH!"
        elif existing.status == "OFFLINE":
            existing.status = "KEMBALI"
        else:
            existing.status = "ONLINE"

        if not existing.mac and mac_norm:
            existing.mac = mac_norm
        if not existing.vendor and (host.vendor or mac_norm):
            existing.vendor = host.vendor or lookup_oui_vendor(mac_norm)
        if not existing.hostname and host.hostname:
            existing.hostname = host.hostname
        existing.last_seen = now_label
        existing.seen_count += 1

    for ip, entry in tracked.items():
        if ip not in seen_ips:
            entry.status = "OFFLINE"

    return tracked


def _render_watcher_table(
    tracked: dict[str, LANWatchEntry],
    subnet: str,
    cycle: int,
    interval_sec: int,
) -> Table:
    """Bangun tabel Rich Live untuk pemantau perangkat LAN."""
    online = sum(1 for e in tracked.values() if e.status != "OFFLINE")
    new_cnt = sum(1 for e in tracked.values() if e.status == "BARU")
    offline = sum(1 for e in tracked.values() if e.status == "OFFLINE")
    mac_chg = sum(1 for e in tracked.values() if e.status == "MAC BERUBAH!")

    tbl = Table(
        title=(
            f"Live LAN Watcher — {subnet} | Siklus #{cycle} (Interval {interval_sec}s) | "
            f"Online={online} | Baru={new_cnt} | Offline={offline} | MAC Berubah={mac_chg} | Ctrl+C Stop"
        ),
        box=box.ROUNDED,
    )
    tbl.add_column("Status", justify="center")
    tbl.add_column("IP Address", style="bold cyan")
    tbl.add_column("MAC Address")
    tbl.add_column("Vendor (OUI)")
    tbl.add_column("Hostname")
    tbl.add_column("Terakhir Terlihat", justify="right")

    for ip in sorted(tracked.keys(), key=ip_sort_key):
        entry = tracked[ip]
        if entry.status == "MAC BERUBAH!":
            badge = status_badge("risk", "MAC BERUBAH!")
        elif entry.status in ("BARU", "KEMBALI"):
            badge = status_badge("warn", entry.status)
        elif entry.status == "OFFLINE":
            badge = status_badge("down", "OFFLINE")
        else:
            badge = status_badge("up", "ONLINE")

        mac_disp = entry.mac or "-"
        if entry.prev_mac and entry.status == "MAC BERUBAH!":
            mac_disp = f"{entry.mac} [red](ex {entry.prev_mac})[/red]"
        tbl.add_row(
            badge,
            entry.ip,
            mac_disp,
            entry.vendor or "-",
            entry.hostname or "-",
            entry.last_seen or "-",
        )

    if not tracked:
        tbl.add_row("-", "-", "-", "-", "Menunggu siklus scan pertama...", "-")
    return tbl


def run_live_lan_watcher(
    session: SessionState,
    target_cidr: Optional[str] = None,
) -> None:
    """Modul 28: Live LAN Device Watcher untuk memantau perangkat masuk/keluar secara real-time."""
    show_module_header(
        "Modul 28: Live LAN Device Watcher",
        "Pemantauan perangkat masuk, keluar, atau berubah MAC pada subnet secara real-time (Ctrl+C berhenti)",
    )
    if not require_binaries("nmap", "ip"):
        return

    try:
        target_subnet, is_local, iface_name = select_subnet_target(session, explicit_cidr=target_cidr)
    except ValueError as exc:
        show_error(f"Format CIDR tidak valid: {exc}")
        return

    interval = 10 if session.non_interactive else prompt_int("Interval scan ulang (detik)", 5, 60, default=10)
    tracked: dict[str, LANWatchEntry] = {}
    cached_names: dict[str, str] = {}
    cycle = 0

    console.print(f"[cyan]Memulai Live LAN Watcher pada {target_subnet}... Tekan Ctrl+C untuk berhenti.[/cyan]\n")
    try:
        with Live(_render_watcher_table(tracked, target_subnet, cycle, interval), console=console, refresh_per_second=2) as live:
            while True:
                cycle += 1
                try:
                    hosts = _discover_subnet_hosts(target_subnet, is_local=is_local, iface_name=iface_name)
                except NmapExecutionError:
                    hosts = []
                # Lengkapi hostname NetBIOS sekali saja untuk IP yang baru terlihat
                new_ips = [h for h in hosts if h.ip not in cached_names]
                if new_ips:
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        for h, nb in zip(new_ips, pool.map(lambda item: query_netbios_name(item.ip, 0.4), new_ips)):
                            cached_names[h.ip] = (nb or {}).get("hostname", "") or h.hostname
                for h in hosts:
                    if not h.hostname and cached_names.get(h.ip):
                        h.hostname = cached_names[h.ip]

                reconcile_lan_snapshot(tracked, hosts)
                live.update(_render_watcher_table(tracked, target_subnet, cycle, interval))
                if session.non_interactive and cycle >= 2:
                    break
                time.sleep(interval)
    except KeyboardInterrupt:
        pass

    console.print()
    console.print(_render_watcher_table(tracked, target_subnet, cycle, interval))

    online_hosts = [
        HostRecord(ip=e.ip, mac=e.mac, vendor=e.vendor, hostname=e.hostname, source="live_lan_watcher")
        for e in tracked.values()
        if e.status != "OFFLINE"
    ]
    if online_hosts:
        session.update_hosts(online_hosts, subnet=target_subnet)

    export_rows = [
        [
            tracked[ip].status,
            ip,
            tracked[ip].mac or "-",
            tracked[ip].vendor or "-",
            tracked[ip].hostname or "-",
            tracked[ip].first_seen,
            tracked[ip].last_seen,
            tracked[ip].prev_mac or "-",
        ]
        for ip in sorted(tracked.keys(), key=ip_sort_key)
    ]
    export_report(
        module_name="live_lan_watcher",
        target=target_subnet,
        headers=["Status", "IP", "MAC", "Vendor", "Hostname", "Pertama_Terlihat", "Terakhir_Terlihat", "MAC_Sebelumnya"],
        rows=export_rows,
        summary_lines=[
            f"Subnet: {target_subnet}",
            f"Total Siklus Scan: {cycle}",
            f"Total Host Pernah Terlihat: {len(tracked)}",
        ],
        title="Live LAN Device Watcher",
        session=session,
    )


def build_pin_arp_command(iface: str, ip: str, mac: str) -> list[str]:
    """Bangun perintah aman untuk mengunci entri ARP statis lokal pada host."""
    ip_str = str(ipaddress.IPv4Address(ip.strip()))
    mac_norm = normalize_mac(mac)
    if not mac_norm:
        raise ValueError(f"Format MAC address tidak valid: {mac}")
    return ["ip", "neigh", "replace", ip_str, "lladdr", mac_norm, "dev", iface, "nud", "permanent"]


def build_unpin_arp_command(iface: str, ip: str, mac: Optional[str] = None) -> list[str]:
    """Bangun perintah untuk mengembalikan entri ARP statis lokal menjadi dinamis."""
    ip_str = str(ipaddress.IPv4Address(ip.strip()))
    if mac:
        mac_norm = normalize_mac(mac)
        if mac_norm:
            return ["ip", "neigh", "replace", ip_str, "lladdr", mac_norm, "dev", iface, "nud", "reachable"]
    return ["ip", "neigh", "del", ip_str, "dev", iface]


def restore_pinned_arp_entries(session: SessionState) -> tuple[int, list[str]]:
    """Kembalikan seluruh entri ARP statis yang dikunci selama sesi ini ke status dinamis."""
    restored = 0
    errors: list[str] = []
    remaining: list[tuple[str, str, str]] = []

    for iface, ip, mac in session.pinned_arp_entries:
        cmd = build_unpin_arp_command(iface, ip, mac)
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=4)
            if res.returncode == 0:
                restored += 1
            else:
                remaining.append((iface, ip, mac))
                errors.append(res.stderr.strip() or f"Gagal pulihkan {ip}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            remaining.append((iface, ip, mac))
            errors.append(str(exc))

    session.pinned_arp_entries = remaining
    return restored, errors


def _render_arp_guard_view(
    monitor: ArpGuardMonitor,
    iface_name: str,
    mode_label: str,
) -> Table:
    """Bangun tabel status ARP Guard & daftar anomali teragregasi."""
    gw_mac = monitor.ip_to_mac.get(monitor.gateway_ip, "-") if monitor.gateway_ip else "-"
    tbl = Table(
        title=(
            f"ARP Guard ({iface_name}, {mode_label}) | Paket={monitor.total_packets} "
            f"(Reply={monitor.total_replies}) | Host Terpantau={len(monitor.ip_to_mac)} | "
            f"GW={monitor.gateway_ip or '-'} ({gw_mac}) | Ctrl+C Stop"
        ),
        box=box.ROUNDED,
        border_style="red" if monitor.alerts else "green",
    )
    tbl.add_column("Tingkat", justify="center")
    tbl.add_column("Jenis Anomali", style="bold")
    tbl.add_column("IP Terkait", style="cyan")
    tbl.add_column("MAC Pengirim")
    tbl.add_column("Vendor (OUI)")
    tbl.add_column("Hit", justify="right")
    tbl.add_column("Keterangan")

    if not monitor.alerts:
        tbl.add_row(
            status_badge("safe", "AMAN"),
            "Tidak ada anomali ARP",
            monitor.gateway_ip or "-",
            gw_mac,
            lookup_oui_vendor(gw_mac) or "-" if gw_mac != "-" else "-",
            "0",
            "Jaringan L2 terpantau stabil.",
        )
        return tbl

    for alert in monitor.alerts.values():
        badge = status_badge("risk", "KRITIS") if alert.kind in ("GATEWAY_SPOOF", "ARP_FLIP") else status_badge("warn", "WASPADA")
        tbl.add_row(
            badge,
            alert.kind,
            alert.ip,
            alert.mac,
            lookup_oui_vendor(alert.mac) or "-",
            str(alert.count),
            f"{alert.detail} ({alert.first_seen}–{alert.last_seen})",
        )
    return tbl


def _run_passive_arp_guard(session: SessionState, iface_name: str) -> None:
    """Pantau lalu lintas ARP secara pasif untuk mendeteksi spoofing atau banjir ARP."""
    topo = get_network_topology()
    gw_ip = topo.default_gateway

    initial: dict[str, str] = {}
    for row in read_arp_neighbors(iface_name):
        if row["mac"] and "FAILED" not in row["state"].upper():
            initial[row["ip"]] = row["mac"]

    if gw_ip and gw_ip not in initial:
        ok, gw_macs = run_arping(gw_ip, interface=iface_name, count=1, timeout=2)
        if ok and gw_macs:
            initial[gw_ip] = gw_macs[0]

    monitor = ArpGuardMonitor(gateway_ip=gw_ip, initial_bindings=initial)

    mode_label = "Sniffer Pasif Scapy"
    sniffer: object = None
    try:
        from scapy.all import ARP, AsyncSniffer  # type: ignore

        def handle_arp(pkt: object) -> None:
            if not pkt.haslayer(ARP):
                return
            arp_layer = pkt[ARP]
            op = int(getattr(arp_layer, "op", 0) or 0)
            src_ip = str(getattr(arp_layer, "psrc", "") or "")
            src_mac = str(getattr(arp_layer, "hwsrc", "") or "")
            monitor.process_arp_event(op=op, src_ip=src_ip, src_mac=src_mac)

        sniffer = start_scapy_sniffer(AsyncSniffer, iface_name, handle_arp, bpf_filter="arp")
        with Live(_render_arp_guard_view(monitor, iface_name, mode_label), console=console, refresh_per_second=2) as live:
            loops = 0
            while True:
                time.sleep(1)
                loops += 1
                live.update(_render_arp_guard_view(monitor, iface_name, mode_label))
                if session.non_interactive and loops >= 5:
                    break
    except ImportError:
        mode_label = "Polling Neighbor"
        show_warning("Scapy tidak tersedia; menggunakan mode polling 'ip neigh' tiap 2 detik.")
        _poll_arp_guard_loop(monitor, iface_name, session.non_interactive)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        mode_label = "Polling Neighbor"
        show_warning(f"Sniffer raw tidak tersedia ({exc}); beralih ke polling tabel neighbor.")
        _poll_arp_guard_loop(monitor, iface_name, session.non_interactive)
    finally:
        if sniffer is not None and getattr(sniffer, "running", False):
            try:
                sniffer.stop()
            except Exception:
                pass

    console.print()
    console.print(_render_arp_guard_view(monitor, iface_name, mode_label))
    export_rows = [
        [a.kind, a.ip, a.mac, lookup_oui_vendor(a.mac) or "-", str(a.count), a.first_seen, a.last_seen, a.detail]
        for a in monitor.alerts.values()
    ] or [["AMAN", gw_ip or "-", monitor.ip_to_mac.get(gw_ip or "", "-"), "-", "0", "-", "-", "Tidak ada anomali ARP"]]
    export_report(
        module_name="arp_guard",
        target=iface_name,
        headers=["Jenis", "IP", "MAC", "Vendor", "Hit", "Pertama", "Terakhir", "Detail"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface_name}",
            f"Gateway Baseline: {gw_ip or '-'}",
            f"Total Paket ARP Dianalisis: {monitor.total_packets} (Reply: {monitor.total_replies})",
            f"Total Jenis Anomali: {len(monitor.alerts)}",
        ],
        title="ARP Guard / Anti-Spoof Monitor",
        session=session,
    )


def _poll_arp_guard_loop(monitor: ArpGuardMonitor, iface_name: str, non_interactive: bool) -> None:
    """Fallback polling tabel neighbor kernel bila raw socket sniffer dibatasi."""
    try:
        with Live(_render_arp_guard_view(monitor, iface_name, "Polling Neighbor"), console=console, refresh_per_second=2) as live:
            cycles = 0
            while True:
                cycles += 1
                for row in read_arp_neighbors(iface_name):
                    if row["mac"] and "FAILED" not in row["state"].upper():
                        monitor.process_arp_event(op=2, src_ip=row["ip"], src_mac=row["mac"])
                live.update(_render_arp_guard_view(monitor, iface_name, "Polling Neighbor"))
                if non_interactive and cycles >= 3:
                    break
                time.sleep(2)
    except KeyboardInterrupt:
        pass


def run_arp_guard(session: SessionState, iface_name: Optional[str] = None) -> None:
    """Modul 29: ARP Guard / Anti-Spoof Defender (Pemantau Pasif & Kunci ARP Statis Lokal)."""
    show_module_header(
        "Modul 29: ARP Guard / Anti-Spoof Defender",
        "Deteksi anomali ARP spoofing secara pasif & kunci ARP statis Gateway/NVR di laptop lokal",
    )
    if not require_binaries("ip"):
        return

    iface = choose_interface(session, explicit_name=iface_name, allow_down=False, prefer_wired=True)
    if iface is None:
        return

    if session.non_interactive:
        _run_passive_arp_guard(session, iface.name)
        return

    while True:
        pin_count = len(session.pinned_arp_entries)
        console.print(
            Panel(
                f"Interface Aktif : [bold cyan]{iface.name}[/bold cyan]\n"
                f"Entri ARP Dikunci: [{'yellow' if pin_count else 'green'}]{pin_count} entri[/{'yellow' if pin_count else 'green'}]",
                title="Status ARP Guard Lokal",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )
        menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        menu.add_row("[cyan][1][/cyan]", "Pantau Anomali & ARP Spoofing Pasif (Live Ctrl+C)")
        menu.add_row("[cyan][2][/cyan]", "Kunci Entri ARP Statis Lokal (Gateway / NVR)")
        menu.add_row("[cyan][3][/cyan]", "Pulihkan Entri ARP Statis ke Mode Dinamis")
        menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
        console.print(menu)

        choice = prompt_int("Pilih aksi ARP Guard", 0, 3, default=1)
        if choice == 0:
            return
        if choice == 1:
            _run_passive_arp_guard(session, iface.name)
            return
        if choice == 2:
            topo = get_network_topology()
            default_ip = topo.default_gateway or ""
            raw_ip = prompt_text("Masukkan IP yang ingin dikunci (mis. IP Gateway/NVR)", default=default_ip or None)
            try:
                ip_val = str(ipaddress.IPv4Address(raw_ip))
            except ValueError:
                show_error("Format IPv4 tidak valid.")
                continue

            detected_mac = ""
            for row in read_arp_neighbors(iface.name):
                if row["ip"] == ip_val and row["mac"]:
                    detected_mac = row["mac"]
                    break
            if not detected_mac:
                ok, macs = run_arping(ip_val, interface=iface.name, count=1, timeout=2)
                if ok and macs:
                    detected_mac = macs[0]

            raw_mac = prompt_text(
                "Masukkan MAC address resmi",
                default=detected_mac or None,
            )
            try:
                cmd = build_pin_arp_command(iface.name, ip_val, raw_mac)
            except ValueError as exc:
                show_error(str(exc))
                continue

            try:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
            except (OSError, subprocess.TimeoutExpired) as exc:
                show_error(f"Gagal menjalankan perintah ip neigh: {exc}")
                continue
            if res.returncode == 0:
                norm_mac = normalize_mac(raw_mac)
                entry = (iface.name, ip_val, norm_mac)
                if entry not in session.pinned_arp_entries:
                    session.pinned_arp_entries.append(entry)
                show_success(f"Entri ARP statis lokal dipasang: {ip_val} -> {norm_mac} (dev {iface.name}, nud permanent).")
            else:
                show_error(res.stderr.strip() or "Gagal mengunci entri ARP statis (pastikan akses root/sudo).")
        elif choice == 3:
            if not session.pinned_arp_entries:
                show_warning("Belum ada entri ARP statis yang dikunci pada sesi ini.")
                continue
            if prompt_confirm(f"Pulihkan {len(session.pinned_arp_entries)} entri ARP statis?", default=True):
                cnt, errs = restore_pinned_arp_entries(session)
                if errs:
                    show_warning(f"Dipulihkan {cnt} entri, error: {'; '.join(errs)}")
                else:
                    show_success(f"{cnt} entri ARP statis dikembalikan ke mode dinamis.")
