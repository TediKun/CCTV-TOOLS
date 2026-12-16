"""Modul 2, 3, 4: Quick Scan Subnet, Deep CCTV Scan, dan Cek 1 IP Spesifik."""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from typing import Optional

from rich import box
from rich.panel import Panel
from rich.table import Table

from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import (
    get_network_topology,
    group_free_ips,
    lookup_oui_vendor,
    require_binaries,
    run_arping,
    run_ping,
    select_subnet_target,
)
from cctvtools.utils.nmap_parser import NmapExecutionError, parse_nmap_hosts, run_nmap_xml
from cctvtools.utils.session import HostRecord, SessionState
from cctvtools.utils.ui import (
    console,
    prompt_text,
    show_error,
    show_module_header,
    status_badge,
)


def _render_free_ip_panel(
    subnet: str,
    total_usable: int,
    used_count: int,
    free_count: int,
    free_ranges: list[str],
) -> None:
    """Tampilkan ringkasan jumlah IP dan rentang IP kosong yang dikelompokkan rapi."""
    summary = (
        f"[bold]Target Subnet:[/bold] {subnet}   "
        f"[bold]Total Host:[/bold] {total_usable}   "
        f"[red]Terpakai: {used_count}[/red]   "
        f"[green]Kosong: {free_count}[/green]"
    )
    if free_ranges:
        # Tampilkan maks 40 rentang di layar agar tidak membanjiri terminal, sisanya tetap ikut di export
        shown = free_ranges[:40]
        body = summary + "\n\n[bold green]Daftar IP Kosong (Per Rentang):[/bold green]\n" + ", ".join(shown)
        if len(free_ranges) > 40:
            body += f"\n[dim]... (+{len(free_ranges) - 40} rentang lagi; simpan laporan untuk melihat semuanya)[/dim]"
    else:
        body = summary + "\n\n[yellow]Tidak ada IP kosong pada subnet ini.[/yellow]"

    console.print(Panel(body, title="Ringkasan Kapasitas IP", border_style="green", box=box.ROUNDED))


def run_quick_scan(session: SessionState, target_cidr: Optional[str] = None) -> None:
    """Modul 2: Quick Scan (Subnet) untuk pemetaan IP Terpakai vs Kosong."""
    show_module_header(
        "Modul 2: Quick Scan (Subnet)",
        "Pemetaan cepat IP terpakai (ARP lokal / ICMP+TCP lintas VLAN) dan daftar IP kosong",
    )
    if not require_binaries("nmap", "ip"):
        return

    try:
        target_subnet, is_local, _ = select_subnet_target(session, explicit_cidr=target_cidr)
    except ValueError as exc:
        show_error(f"Format CIDR tidak valid: {exc}")
        return
    nmap_args = (
        ["-sn", "-PR", target_subnet]
        if is_local
        else ["-sn", "-PE", "-PS80,443,554,8000,37777", target_subnet]
    )

    try:
        root = run_nmap_xml(nmap_args, status_text=f"Memindai subnet {target_subnet}...")
        hosts = parse_nmap_hosts(root, source="quick_scan")
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    session.update_hosts(hosts, subnet=target_subnet)
    used_ips = {h.ip for h in hosts}
    total_usable, free_count, free_ranges = group_free_ips(target_subnet, used_ips)

    console.print()
    _render_free_ip_panel(target_subnet, total_usable, len(hosts), free_count, free_ranges)

    table = Table(title=f"Daftar IP Terpakai ({len(hosts)})", box=box.ROUNDED)
    table.add_column("IP Address", style="bold cyan")
    table.add_column("MAC Address")
    table.add_column("Vendor (OUI)")

    export_rows: list[list[str]] = []
    for host in hosts:
        table.add_row(host.ip, host.mac or "-", host.vendor or "-")
        export_rows.append(["TERPAKAI", host.ip, host.mac or "-", host.vendor or "-"])

    if not hosts:
        table.add_row("-", "-", "Tidak ada host aktif terdeteksi")
    console.print(table)

    for rng in free_ranges:
        export_rows.append(["KOSONG", rng, "-", "-"])

    export_report(
        module_name="quick_scan",
        target=target_subnet,
        headers=["Status", "IP_atau_Rentang", "MAC_Address", "Vendor"],
        rows=export_rows,
        summary_lines=[
            f"Target Subnet: {target_subnet}",
            f"Total Host Usable: {total_usable}",
            f"Terpakai: {len(hosts)}",
            f"Kosong: {free_count}",
        ],
        title="Quick Scan Subnet",
        session=session,
    )


def run_deep_cctv_scan(session: SessionState, target_cidr: Optional[str] = None) -> None:
    """Modul 3: Deep CCTV Scan (Subnet) dengan deteksi layanan port CCTV & http-title."""
    show_module_header(
        "Modul 3: Deep CCTV Scan (Subnet)",
        "Pemindaian port CCTV (80,443,554,8000,8080,37777,34567,8899) & identifikasi perangkat",
    )
    if not require_binaries("nmap", "ip"):
        return

    try:
        target_subnet, _, _ = select_subnet_target(session, explicit_cidr=target_cidr)
    except ValueError as exc:
        show_error(f"Format CIDR tidak valid: {exc}")
        return
    nmap_args = [
        "-sV",
        "--script",
        "http-title",
        "-p",
        "80,443,554,8000,8080,37777,34567,8899",
        "--version-intensity",
        "3",
        "-T4",
        target_subnet,
    ]

    try:
        root = run_nmap_xml(
            nmap_args,
            status_text=f"Deep CCTV Scan pada {target_subnet} (mohon tunggu)...",
        )
        hosts = parse_nmap_hosts(root, source="deep_cctv_scan")
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    session.update_hosts(hosts, subnet=target_subnet)
    used_ips = {h.ip for h in hosts}
    total_usable, free_count, free_ranges = group_free_ips(target_subnet, used_ips)
    cctv_count = sum(1 for h in hosts if h.is_cctv)

    console.print()
    _render_free_ip_panel(target_subnet, total_usable, len(hosts), free_count, free_ranges)

    table = Table(
        title=f"Hasil Deep CCTV Scan ({len(hosts)} aktif, {cctv_count} terindikasi CCTV)",
        box=box.ROUNDED,
    )
    table.add_column("Kategori", justify="center")
    table.add_column("IP", style="bold cyan")
    table.add_column("MAC")
    table.add_column("Vendor")
    table.add_column("Indikasi Perangkat / Model")
    table.add_column("Port Terbuka")

    export_rows: list[list[str]] = []
    for host in hosts:
        badge = status_badge("cctv") if host.is_cctv else status_badge("other")
        cat_txt = "CCTV" if host.is_cctv else "NON-CCTV"
        hint = host.device_hint or "-"
        ports_str = host.open_ports_str
        table.add_row(
            badge,
            host.ip,
            host.mac or "-",
            host.vendor or "-",
            hint,
            ports_str,
        )
        export_rows.append([cat_txt, host.ip, host.mac or "-", host.vendor or "-", hint, ports_str])

    if not hosts:
        table.add_row("-", "-", "-", "-", "Tidak ada perangkat aktif ditemukan", "-")
    console.print(table)

    for rng in free_ranges:
        export_rows.append(["KOSONG", rng, "-", "-", "-", "-"])

    export_report(
        module_name="deep_cctv_scan",
        target=target_subnet,
        headers=["Kategori", "IP", "MAC", "Vendor", "Indikasi_Perangkat", "Port_Terbuka"],
        rows=export_rows,
        summary_lines=[
            f"Target Subnet: {target_subnet}",
            f"Total Host Aktif: {len(hosts)}",
            f"Terindikasi CCTV: {cctv_count}",
            f"IP Kosong: {free_count}",
        ],
        title="Deep CCTV Scan",
        session=session,
    )


def run_single_ip_check(session: SessionState, target_ip_arg: Optional[str] = None) -> None:
    """Modul 4: Cek 1 IP Spesifik sebelum dipakai kamera baru."""
    show_module_header(
        "Modul 4: Cek 1 IP Spesifik",
        "Validasi cepat 1 IP via ARP probe, ICMP ping, dan quick port scan (anti-blokir ICMP)",
    )
    if not require_binaries("nmap"):
        return

    if target_ip_arg:
        try:
            ip_obj = ipaddress.IPv4Address(target_ip_arg.strip())
            target_ip = str(ip_obj)
        except ValueError:
            show_error(f"Alamat IPv4 tidak valid: {target_ip_arg}")
            return
    else:
        while True:
            raw_ip = prompt_text("Masukkan IP yang ingin dicek (contoh: 192.168.1.50)")
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
                target_ip = str(ip_obj)
                break
            except ValueError:
                console.print("[red]Alamat IPv4 tidak valid.[/red]")

    topo = get_network_topology()
    local_iface: Optional[str] = None
    for iface in topo.interfaces:
        for cidr in iface.ipv4_cidrs:
            if ip_obj in ipaddress.IPv4Interface(cidr).network:
                local_iface = iface.name
                break
        if local_iface:
            break

    arp_alive = False
    arp_macs: list[str] = []
    if local_iface:
        with console.status(f"[cyan]Menjalankan ARP probe via {local_iface}...[/cyan]"):
            arp_alive, arp_macs = run_arping(
                target_ip, interface=local_iface, count=2, timeout=2, duplicate_check=False
            )

    with console.status("[cyan]Menjalankan ICMP ping...[/cyan]"):
        icmp_alive, rtt_ms = run_ping(target_ip, count=2, timeout_sec=1)

    parsed_host: Optional[HostRecord] = None
    tcp_closed_reset = False
    try:
        root = run_nmap_xml(
            [
                "-Pn",
                "-sV",
                "-p",
                "21,22,23,80,443,554,8000,8080,8443,37777,34567,8899",
                "-T4",
                target_ip,
            ],
            status_text=f"Memindai port umum pada {target_ip}...",
        )
        found = parse_nmap_hosts(root, source="single_ip_check")
        if found:
            parsed_host = found[0]
        tcp_closed_reset = _has_closed_tcp_reply(root)
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    open_ports = parsed_host.open_ports_str if parsed_host else "-"
    has_open_ports = bool(parsed_host and parsed_host.ports)
    mac = (parsed_host.mac if parsed_host and parsed_host.mac else "") or (arp_macs[0] if arp_macs else "")
    vendor = (parsed_host.vendor if parsed_host and parsed_host.vendor else "") or lookup_oui_vendor(mac)

    is_used = arp_alive or icmp_alive or has_open_ports or tcp_closed_reset
    badge = status_badge("used") if is_used else status_badge("free")
    status_label = "TERPAKAI" if is_used else "AMAN / KOSONG"

    table = Table(title=f"Hasil Pengecekan IP {target_ip}", box=box.ROUNDED)
    table.add_column("Parameter", style="bold")
    table.add_column("Hasil")
    table.add_row("Status IP", badge)
    table.add_row("ARP Probe", f"[red]Merespons[/red] ({', '.join(arp_macs)})" if arp_alive else "[green]Tidak ada balasan[/green]" if local_iface else "[dim]Dilewati (lintas subnet)[/dim]")
    table.add_row("ICMP Ping", f"[red]Reply ({rtt_ms} ms)[/red]" if icmp_alive else "[green]Timeout / tidak membalas[/green]")
    table.add_row("Respon TCP Stack", "[red]Aktif (Port terbuka atau TCP RST)[/red]" if (has_open_ports or tcp_closed_reset) else "[green]Tidak ada balasan TCP[/green]")
    table.add_row("MAC Address", mac or "-")
    table.add_row("Vendor (OUI)", vendor or "-")
    table.add_row("Port Terbuka", open_ports)
    console.print()
    console.print(table)

    export_report(
        module_name="cek_ip",
        target=target_ip,
        headers=["IP", "Status", "ARP_Probe", "ICMP_Ping", "MAC", "Vendor", "Port_Terbuka"],
        rows=[
            [
                target_ip,
                status_label,
                "Ya" if arp_alive else "Tidak",
                f"Reply {rtt_ms}ms" if icmp_alive else "Tidak",
                mac or "-",
                vendor or "-",
                open_ports,
            ]
        ],
        summary_lines=[f"IP: {target_ip}", f"Status: {status_label}"],
        title="Cek 1 IP Spesifik",
        session=session,
    )


def _has_closed_tcp_reply(root: ET.Element) -> bool:
    """Deteksi apakah ada port berstatus 'closed' (host aktif membalas TCP RST meski ICMP diblokir)."""
    for state_el in root.findall(".//port/state"):
        if state_el.get("state") == "closed":
            return True
    return False
