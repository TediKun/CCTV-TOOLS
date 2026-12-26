"""Modul 7, 8, 9, 10: IP Conflict, Multi-Ping Watchdog, DHCP Discover, dan Ethtool/Jalur."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from rich import box
from rich.live import Live
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from cctvtools.modules.segment_sniffer import LldpInfo, parse_lldp_tlvs
from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import (
    choose_interface,
    get_network_topology,
    ip_sort_key,
    lookup_oui_vendor,
    normalize_mac,
    require_binaries,
    run_arping,
    run_ping,
    select_subnet_target,
    start_scapy_sniffer,
)
from cctvtools.utils.nmap_parser import (
    NmapExecutionError,
    parse_dhcp_discover,
    run_nmap_xml,
)
from cctvtools.utils.session import SessionState
from cctvtools.utils.ui import (
    console,
    prompt_confirm,
    prompt_int,
    prompt_text,
    select_target_ips,
    show_error,
    show_module_header,
    show_success,
    show_warning,
    status_badge,
)


@dataclass
class WatchdogStat:
    """Statistik ringkas pemantauan ping untuk satu target IP (tanpa event log panjang)."""

    ip: str
    sent: int = 0
    received: int = 0
    disconnects: int = 0
    last_up: Optional[bool] = None
    last_rtt: Optional[float] = None
    min_rtt: Optional[float] = None
    max_rtt: Optional[float] = None
    sum_rtt: float = 0.0

    def record(self, success: bool, rtt_ms: Optional[float]) -> None:
        """Perbarui metrik dari satu hasil ICMP ping."""
        self.sent += 1
        if success:
            self.received += 1
            self.last_up = True
            self.last_rtt = rtt_ms
            if rtt_ms is not None:
                self.sum_rtt += rtt_ms
                self.min_rtt = rtt_ms if self.min_rtt is None else min(self.min_rtt, rtt_ms)
                self.max_rtt = rtt_ms if self.max_rtt is None else max(self.max_rtt, rtt_ms)
        else:
            if self.last_up is True:
                self.disconnects += 1
            elif self.last_up is None:
                # Mulai dalam kondisi down juga dihitung sebagai 1 kejadian terputus
                self.disconnects += 1
            self.last_up = False
            self.last_rtt = None

    @property
    def loss_pct(self) -> float:
        """Persentase packet loss."""
        if self.sent == 0:
            return 0.0
        return round(((self.sent - self.received) / self.sent) * 100.0, 1)

    @property
    def avg_rtt(self) -> Optional[float]:
        """Rata-rata latency dalam ms."""
        if self.received == 0 or self.min_rtt is None:
            return None
        return round(self.sum_rtt / self.received, 2)


def run_ip_conflict_check(session: SessionState) -> None:
    """Modul 7: Deteksi IP Conflict (ARP Duplicate) pada 1 IP atau seluruh subnet."""
    show_module_header(
        "Modul 7: Deteksi IP Conflict (ARP Duplicate)",
        "Mengirim ARP request berulang untuk mendeteksi >1 MAC address memakai IP yang sama",
    )
    if not require_binaries("ip"):
        return

    iface = choose_interface(session, allow_down=False, prefer_wired=True)
    if iface is None:
        return

    console.print("Mode target:")
    mode_tbl = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    mode_tbl.add_row("[cyan][1][/cyan]", "Pindai seluruh subnet lokal / CIDR")
    mode_tbl.add_row("[cyan][2][/cyan]", "Uji 1 IP atau daftar IP spesifik")
    console.print(mode_tbl)
    mode = prompt_int("Pilih mode", 1, 2, default=1)

    if mode == 1:
        subnet_cidr, _, _ = select_subnet_target(session)
        net = ipaddress.IPv4Network(subnet_cidr, strict=False)
        target_ips = [str(ip) for ip in net.hosts()] if net.prefixlen < 31 else [str(ip) for ip in net]
        target_label = subnet_cidr
    else:
        target_ips, target_label = select_target_ips(
            session, allow_file=True, prefer_cctv=False, allow_cidr=False
        )

    if not target_ips:
        show_warning("Tidak ada target IP untuk diuji.")
        return

    ip_to_macs = defaultdict(set, _detect_arp_duplicates(iface.name, target_ips))
    if iface.mac and normalize_mac(iface.mac) != "00:00:00:00:00:00":
        local_mac = normalize_mac(iface.mac)
        target_set = set(target_ips)
        for cidr in iface.ipv4_cidrs:
            local_ip = cidr.split("/", 1)[0]
            if local_ip in target_set:
                ip_to_macs[local_ip].add(local_mac)

    conflicts = {ip: sorted(macs) for ip, macs in ip_to_macs.items() if len(macs) > 1}

    if conflicts:
        show_error(
            f"TERDETEKSI {len(conflicts)} IP CONFLICT (DUPLICATE ARP)!\n"
            "Segera periksa perangkat dengan MAC di bawah ini.",
            title="PERINGATAN IP CONFLICT",
        )
        c_table = Table(title="Daftar IP Conflict", box=box.ROUNDED, border_style="red")
        c_table.add_column("IP Bermasalah", style="bold red")
        c_table.add_column("Jumlah MAC", justify="right")
        c_table.add_column("MAC & Vendor yang Bentrok")

        export_rows: list[list[str]] = []
        for ip in sorted(conflicts.keys(), key=ip_sort_key):
            macs = conflicts[ip]
            details = [f"{m} ({lookup_oui_vendor(m) or 'Vendor tidak dikenal'})" for m in macs]
            c_table.add_row(ip, str(len(macs)), "\n".join(details))
            export_rows.append([ip, "CONFLICT", str(len(macs)), "; ".join(details)])
        console.print(c_table)
    else:
        show_success(
            f"Tidak ditemukan IP conflict pada {len(target_ips)} target IP yang diuji "
            f"({len(ip_to_macs)} host aktif merespons dengan MAC tunggal).",
            title="Bebas IP Conflict",
        )
        export_rows = []
        for ip in sorted(ip_to_macs.keys(), key=ip_sort_key):
            mac = next(iter(ip_to_macs[ip]))
            vendor = lookup_oui_vendor(mac) or "-"
            export_rows.append([ip, "AMAN", "1", f"{mac} ({vendor})"])

    export_report(
        module_name="ip_conflict",
        target=target_label,
        headers=["IP", "Status", "Jumlah_MAC", "Detail_MAC_Vendor"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface.name}",
            f"Total Target Diuji: {len(target_ips)}",
            f"Host Merespons ARP: {len(ip_to_macs)}",
            f"IP Conflict Terdeteksi: {len(conflicts)}",
        ],
        title="Deteksi IP Conflict (ARP Duplicate)",
        session=session,
    )

    if conflicts and not session.non_interactive:
        first_ip = sorted(conflicts.keys(), key=ip_sort_key)[0]
        try:
            if prompt_confirm(
                "Jalankan Device Cut (Modul 31) untuk memutus perangkat yang bentrok? "
                f"(contoh target: {first_ip})",
                default=False,
            ):
                from cctvtools.modules import device_cut

                target = prompt_text(
                    "Target cut [Nomor/IP/nama/vendor] atau `cut <target>`",
                    default=first_ip,
                )
                device_cut.run_device_cut(session, target_ip=target, iface_name=iface.name)
        except (EOFError, KeyboardInterrupt):
            console.print("[dim]Tindak lanjut cut dilewati.[/dim]")


def _detect_arp_duplicates(iface_name: str, target_ips: list[str]) -> dict[str, set[str]]:
    """Kirim beberapa putaran ARP request & tangkap semua balasan unik per IP."""
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    target_set = set(target_ips)
    used_scapy = False

    try:
        from scapy.all import ARP, AsyncSniffer, Ether, sendp  # type: ignore

        def on_arp(pkt: object) -> None:
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                if int(getattr(arp, "op", 0)) == 2:
                    psrc = str(arp.psrc)
                    hwsrc = str(arp.hwsrc).upper()
                    if psrc in target_set and hwsrc and hwsrc != "00:00:00:00:00:00":
                        ip_to_macs[psrc].add(hwsrc)

        sniffer = start_scapy_sniffer(AsyncSniffer, iface_name, on_arp, bpf_filter="arp")
        try:
            with console.status(
                f"[cyan]Mengirim ARP duplicate probe ke {len(target_ips)} IP via {iface_name}...[/cyan]",
                spinner="dots",
            ):
                frames = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in target_ips]
                for _ in range(3):
                    # Kirim per batch agar buffer socket tidak drop pada subnet besar
                    for idx in range(0, len(frames), 64):
                        sendp(frames[idx : idx + 64], iface=iface_name, verbose=0)
                        time.sleep(0.05)
                    time.sleep(0.45)
            used_scapy = True
        finally:
            if getattr(sniffer, "running", False):
                try:
                    sniffer.stop()
                except Exception:
                    pass
    except Exception as exc:
        if not isinstance(exc, ImportError):
            show_warning(f"Sniffer raw Scapy tidak dapat dipakai ({exc}); beralih ke probe paralel arping -D.")

        def _probe_arping(ip: str) -> tuple[str, list[str]]:
            _, macs = run_arping(ip, interface=iface_name, count=2, timeout=1, duplicate_check=True)
            return ip, macs

        workers = max(1, min(16, len(target_ips)))
        with console.status(f"[cyan]Menjalankan arping -D paralel ke {len(target_ips)} IP...[/cyan]"):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for ip, macs in pool.map(_probe_arping, target_ips):
                    for m in macs:
                        ip_to_macs[ip].add(m)

    # Verifikasi tambahan dengan arping -D untuk IP target sedikit jika tadinya memakai Scapy
    if used_scapy and len(target_ips) <= 5:
        for ip in target_ips:
            _, macs = run_arping(ip, interface=iface_name, count=2, timeout=1, duplicate_check=True)
            for m in macs:
                ip_to_macs[ip].add(m)

    return dict(ip_to_macs)


def run_multi_ping_watchdog(session: SessionState) -> None:
    """Modul 8: Multi-Ping Monitor (Live Watchdog) tanpa event log panjang."""
    show_module_header(
        "Modul 8: Multi-Ping Monitor (Live Watchdog)",
        "Pemantauan stabilitas kamera/NVR real-time. Tekan Ctrl+C untuk berhenti & lihat ringkasan",
    )
    if not require_binaries("ping"):
        return

    ips, target_label = select_target_ips(
        session, allow_file=True, prefer_cctv=True, allow_cidr=False
    )
    if not ips:
        show_warning("Daftar IP kosong.")
        return

    stats = {ip: WatchdogStat(ip=ip) for ip in ips}
    interval_sec = 1.0

    def render_table() -> Table:
        tbl = Table(
            title=f"Live Watchdog ({len(ips)} target) — Tekan Ctrl+C untuk berhenti",
            box=box.ROUNDED,
        )
        tbl.add_column("IP Target", style="bold cyan")
        tbl.add_column("Status", justify="center")
        tbl.add_column("Latency", justify="right")
        tbl.add_column("Min / Avg / Max (ms)", justify="right")
        tbl.add_column("Loss (%)", justify="right")
        tbl.add_column("Total Terputus", justify="right")

        for ip in ips:
            st = stats[ip]
            if st.last_up is None:
                st_badge = "[dim]...[/dim]"
            elif st.last_up:
                st_badge = status_badge("up")
            else:
                st_badge = status_badge("down")

            lat_str = f"{st.last_rtt:.1f} ms" if st.last_rtt is not None else "-"
            if st.min_rtt is not None and st.avg_rtt is not None and st.max_rtt is not None:
                mmm = f"{st.min_rtt:.1f} / {st.avg_rtt:.1f} / {st.max_rtt:.1f}"
            else:
                mmm = "-"
            loss_style = "green" if st.loss_pct == 0 else ("yellow" if st.loss_pct < 20 else "red")
            disc_style = "green" if st.disconnects == 0 else "red"

            tbl.add_row(
                ip,
                st_badge,
                lat_str,
                mmm,
                f"[{loss_style}]{st.loss_pct:.1f}%[/{loss_style}]",
                f"[{disc_style}]{st.disconnects}[/{disc_style}]",
            )
        return tbl

    max_workers = min(32, len(ips))
    console.print()
    try:
        with Live(render_table(), console=console, refresh_per_second=2) as live:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                while True:
                    cycle_start = time.monotonic()
                    futures = {ip: pool.submit(run_ping, ip, 1, 1) for ip in ips}
                    for ip, fut in futures.items():
                        ok, rtt = fut.result()
                        stats[ip].record(ok, rtt)
                    live.update(render_table())

                    elapsed = time.monotonic() - cycle_start
                    sleep_time = max(0.2, interval_sec - elapsed)
                    time.sleep(sleep_time)
    except KeyboardInterrupt:
        console.print("\n[yellow]Watchdog dihentikan (Ctrl+C). Menampilkan ringkasan akhir...[/yellow]")

    console.print(render_table())

    export_rows: list[list[str]] = []
    for ip in ips:
        st = stats[ip]
        last_status = "UP" if st.last_up else ("DOWN" if st.last_up is False else "N/A")
        mmm = (
            f"{st.min_rtt:.1f}/{st.avg_rtt:.1f}/{st.max_rtt:.1f}"
            if st.min_rtt is not None and st.avg_rtt is not None and st.max_rtt is not None
            else "-"
        )
        export_rows.append(
            [
                ip,
                last_status,
                f"{st.last_rtt:.1f}" if st.last_rtt is not None else "-",
                mmm,
                f"{st.loss_pct:.1f}%",
                str(st.disconnects),
                f"{st.received}/{st.sent}",
            ]
        )

    export_report(
        module_name="watchdog_ping",
        target=target_label,
        headers=["IP", "Status_Akhir", "Latency_ms", "Min_Avg_Max_ms", "Packet_Loss", "Total_Terputus", "Reply_Sent"],
        rows=export_rows,
        summary_lines=[
            f"Total Target Dipantau: {len(ips)}",
            "Ringkasan akhir statistik ping (tanpa event log)",
        ],
        title="Ringkasan Multi-Ping Watchdog",
        session=session,
    )


def run_dhcp_discover(session: SessionState) -> None:
    """Modul 9: Cek DHCP Server & Pool untuk menghindari bentrok IP statis CCTV."""
    show_module_header(
        "Modul 9: Cek DHCP Server & Pool",
        "Mendeteksi keberadaan DHCP Server aktif beserta gateway, DNS, dan IP yang ditawarkan",
    )
    if not require_binaries("nmap"):
        return

    iface = choose_interface(session, allow_down=False, prefer_wired=True)
    if iface is None:
        return

    try:
        root = run_nmap_xml(
            ["--script", "broadcast-dhcp-discover", "-e", iface.name],
            status_text=f"Mengirim broadcast DHCP Discover lewat {iface.name}...",
        )
        offers = parse_dhcp_discover(root)
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    if not offers:
        show_success(
            f"Tidak ada DHCP Server yang merespons broadcast di interface {iface.name}.\n"
            "Jaringan kemungkinan murni statis atau DHCP relay diblokir.",
            title="Tidak Ada DHCP Server",
        )
        return

    if len(offers) > 1:
        show_warning(
            f"Terdeteksi {len(offers)} respons DHCP Server! Periksa apakah ada rogue router/DHCP ganda.",
            title="Multi DHCP Server Terdeteksi",
        )

    table = Table(title=f"Hasil DHCP Discover ({iface.name})", box=box.ROUNDED)
    table.add_column("DHCP Server", style="bold cyan")
    table.add_column("IP Offered", style="bold yellow")
    table.add_column("Subnet Mask")
    table.add_column("Router / Gateway")
    table.add_column("DNS Server")
    table.add_column("Lease Time")

    export_rows: list[list[str]] = []
    for offer in offers:
        srv = offer.get("Server Identifier", offer.get("server_identifier", "-"))
        offered = offer.get("IP Offered", offer.get("ip_offered", "-"))
        mask = offer.get("Subnet Mask", offer.get("subnet_mask", "-"))
        router = offer.get("Router", offer.get("router", "-"))
        dns = offer.get("Domain Name Server", offer.get("domain_name_server", "-"))
        lease = offer.get("IP Address Lease Time", offer.get("ip_address_lease_time", "-"))

        table.add_row(srv, offered, mask, router, dns, lease)
        export_rows.append([srv, offered, mask, router, dns, lease])

    console.print()
    console.print(table)
    console.print(
        "[yellow]Catatan:[/yellow] Protokol DHCP standar hanya menginformasikan IP yang ditawarkan "
        "(IP Offered), bukan batas awal-akhir pool. Hindari menyetel IP statis kamera di sekitar IP Offered tersebut."
    )

    export_report(
        module_name="dhcp_check",
        target=iface.name,
        headers=["DHCP_Server", "IP_Offered", "Subnet_Mask", "Router", "DNS", "Lease_Time"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface.name}",
            f"Total DHCP Offer Diterima: {len(offers)}",
        ],
        title="Cek DHCP Server & Pool",
        session=session,
    )


def parse_ethtool_output(raw: str) -> dict[str, str]:
    """Ekstrak Link detected, Speed, Duplex, dan Auto-negotiation dari output ethtool."""
    info = {
        "link_detected": "Unknown",
        "speed": "Unknown",
        "duplex": "Unknown",
        "auto_neg": "Unknown",
    }
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "link detected":
            info["link_detected"] = val
        elif kl == "speed":
            info["speed"] = val
        elif kl == "duplex":
            info["duplex"] = val
        elif kl == "auto-negotiation":
            info["auto_neg"] = val
    return info


def parse_ethtool_stats(raw: str) -> dict[str, int]:
    """Ekstrak counter error/drop/crc dari output `ethtool -S <iface>` yang bernilai > 0."""
    errors: dict[str, int] = {}
    interest_tokens = ("err", "crc", "drop", "miss", "fail", "collision", "over", "abort", "fifo")
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        val_str = v.strip()
        if not key or not val_str.isdigit():
            continue
        val = int(val_str)
        low_key = key.lower()
        if val > 0 and any(tok in low_key for tok in interest_tokens):
            errors[key] = val
    return errors


def run_cable_and_path_check(session: SessionState, iface_name: Optional[str] = None) -> None:
    """Modul 10: Cek Fisik Kabel (ethtool + error counter) & Jalur koneksi Gateway/NVR/Internet."""
    show_module_header(
        "Modul 10: Cek Fisik Kabel (ethtool) & Jalur",
        "Mendiagnosis link fisik RJ45, CRC/frame error counter (ethtool -S), dan jalur Gateway/NVR/P2P",
    )
    if not require_binaries("ethtool", "ping"):
        return

    iface = choose_interface(session, allow_down=True, prefer_wired=True, explicit_name=iface_name)
    if iface is None:
        return

    try:
        eth_res = subprocess.run(
            ["ethtool", iface.name], capture_output=True, text=True, check=False, timeout=5
        )
        eth_raw = f"{eth_res.stdout}\n{eth_res.stderr}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        show_error(f"Gagal menjalankan ethtool: {exc}")
        return

    eth_info = parse_ethtool_output(eth_raw)

    nic_errors: dict[str, int] = {}
    try:
        stats_res = subprocess.run(
            ["ethtool", "-S", iface.name], capture_output=True, text=True, check=False, timeout=5
        )
        if stats_res.returncode == 0:
            nic_errors = parse_ethtool_stats(stats_res.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass

    link_ok = eth_info["link_detected"].lower() == "yes"
    speed_str = eth_info["speed"]
    duplex_str = eth_info["duplex"]

    phys_issues: list[str] = []
    if not link_ok:
        phys_issues.append("Link tidak terdeteksi (kabel lepas / switch mati / port rusak)")
    if "half" in duplex_str.lower():
        phys_issues.append("HALF DUPLEX terdeteksi! Berisiko tinggi packet collision & video patah-patah")
    if speed_str.startswith("10Mb"):
        phys_issues.append("Speed turun ke 10Mb/s! Periksa crimping RJ45 / kualitas kabel LAN")
    elif speed_str.startswith("100Mb"):
        phys_issues.append("Speed negosiasi 100Mb/s (normal untuk kamera 100M, cek kabel jika switch Gigabit)")
    if nic_errors:
        err_preview = ", ".join(f"{k}={v}" for k, v in list(nic_errors.items())[:5])
        phys_issues.append(f"Terdeteksi error counter fisik pada NIC ({err_preview}) — cek kabel/konektor RJ45!")

    phys_table = Table(title=f"Diagnostik Fisik Interface {iface.name}", box=box.ROUNDED)
    phys_table.add_column("Parameter", style="bold")
    phys_table.add_column("Nilai")
    phys_table.add_row("Link Detected", f"[green]{eth_info['link_detected']}[/green]" if link_ok else f"[red]{eth_info['link_detected']}[/red]")
    phys_table.add_row("Speed", f"[red]{speed_str}[/red]" if speed_str.startswith("10Mb") else (f"[yellow]{speed_str}[/yellow]" if speed_str.startswith("100Mb") else f"[green]{speed_str}[/green]"))
    phys_table.add_row("Duplex", f"[red]{duplex_str}[/red]" if "half" in duplex_str.lower() else f"[green]{duplex_str}[/green]")
    phys_table.add_row("Auto-Negotiation", eth_info["auto_neg"])
    phys_table.add_row(
        "NIC Error Counter (ethtool -S)",
        f"[red]{', '.join(f'{k}={v}' for k, v in nic_errors.items())}[/red]"
        if nic_errors
        else "[green]0 CRC / Frame / Drop Error[/green]",
    )
    console.print()
    console.print(phys_table)

    if phys_issues:
        show_warning("\n".join(f"• {msg}" for msg in phys_issues), title="Diagnosis Fisik Kabel")

    # Cek Jalur Konektivitas
    topo = get_network_topology()
    gw_target = iface.gateway or topo.default_gateway
    gw_label = f"Gateway ({iface.name})" if iface.gateway else f"Gateway Default ({topo.default_interface or '-'})"
    nvr_ip = "" if session.non_interactive else prompt_text("Masukkan IP NVR untuk diuji jalur (kosongkan jika tidak perlu)", default="")

    path_checks: list[tuple[str, str, bool, str]] = []
    with console.status("[cyan]Menguji konektivitas jalur & resolusi DNS...[/cyan]"):
        if gw_target:
            ok, rtt = run_ping(gw_target, count=3, timeout_sec=1)
            path_checks.append((gw_label, gw_target, ok, f"{rtt} ms" if rtt is not None else "Timeout"))
        else:
            path_checks.append(("Gateway", "-", False, "Gateway tidak terkonfigurasi"))

        if nvr_ip:
            try:
                ipaddress.IPv4Address(nvr_ip)
                ok, rtt = run_ping(nvr_ip, count=3, timeout_sec=1)
                path_checks.append(("NVR Lokal", nvr_ip, ok, f"{rtt} ms" if rtt is not None else "Timeout"))
            except ValueError:
                path_checks.append(("NVR Lokal", nvr_ip, False, "Format IP tidak valid"))

        ok_dns, rtt_dns = run_ping("8.8.8.8", count=2, timeout_sec=1)
        path_checks.append(("Internet IP (DNS Google)", "8.8.8.8", ok_dns, f"{rtt_dns} ms" if rtt_dns is not None else "Timeout"))

        for domain, label in (
            ("google.com", "DNS Publik"),
            ("dev.hik-connect.com", "Cloud P2P Hikvision"),
            ("www.easy4ip.com", "Cloud P2P Dahua"),
        ):
            resolved_ok, detail = _resolve_domain(domain)
            path_checks.append((label, domain, resolved_ok, detail))

    j_table = Table(title="Hasil Uji Jalur & Internet / P2P Cloud", box=box.ROUNDED)
    j_table.add_column("Jalur", style="bold")
    j_table.add_column("Target")
    j_table.add_column("Status", justify="center")
    j_table.add_column("Latency / Hasil")

    export_rows: list[list[str]] = [
        ["Fisik Kabel", iface.name, "OK" if link_ok and not phys_issues else "PERHATIAN", f"Link={eth_info['link_detected']}, Speed={speed_str}, Duplex={duplex_str}"]
    ]

    for label, target, ok, detail in path_checks:
        st_badge = status_badge("safe", "TEMBUS") if ok else status_badge("risk", "GAGAL")
        j_table.add_row(label, target, st_badge, detail)
        export_rows.append([label, target, "TEMBUS" if ok else "GAGAL", detail])

    console.print()
    console.print(j_table)

    export_report(
        module_name="cable_path_check",
        target=iface.name,
        headers=["Kategori", "Target", "Status", "Detail"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface.name}",
            f"Link: {eth_info['link_detected']} | Speed: {speed_str} | Duplex: {duplex_str}",
        ],
        title="Cek Fisik Kabel & Jalur",
        session=session,
    )


def _resolve_domain(domain: str) -> tuple[bool, str]:
    """Uji resolusi DNS domain untuk memastikan akses P2P/Cloud."""
    try:
        infos = socket.getaddrinfo(domain, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos})
        return True, f"Resolved -> {', '.join(ips[:2])}"
    except socket.gaierror as exc:
        return False, f"DNS Gagal ({exc.strerror or exc})"


def run_storm_and_lldp_check(session: SessionState) -> None:
    """Modul 19: Deteksi Broadcast/ARP Storm (Looping Kabel) & Inspeksi PoE/VLAN LLDP-MED."""
    show_module_header(
        "Modul 19: Deteksi Broadcast Storm & PoE/VLAN LLDP",
        "Mengukur laju broadcast/ARP per detik (deteksi switch loop) & membaca PVID VLAN / daya PoE",
    )
    iface = choose_interface(session, allow_down=False, prefer_wired=True)
    if iface is None:
        return

    duration = prompt_int("Durasi pengukuran traffic (detik)", 3, 20, default=6)

    try:
        from scapy.all import ARP, AsyncSniffer, Ether  # type: ignore
    except ImportError:
        show_error("Library Python 'scapy' belum terpasang.")
        return

    counts = {"total": 0, "broadcast": 0, "arp": 0, "multicast": 0}
    talkers: Counter[str] = Counter()
    lldp_entries: list[LldpInfo] = []
    seen_lldp_summaries: set[str] = set()

    def handle_pkt(pkt: object) -> None:
        counts["total"] += 1
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            src_mac = str(getattr(eth, "src", "")).upper()
            dst_mac = str(getattr(eth, "dst", "")).lower()
            eth_type = getattr(eth, "type", 0)
            if src_mac:
                talkers[src_mac] += 1
            if dst_mac == "ff:ff:ff:ff:ff:ff":
                counts["broadcast"] += 1
            elif dst_mac.startswith(("01:00:5e", "33:33", "01:80:c2")):
                counts["multicast"] += 1
            if eth_type == 0x88CC:
                info = parse_lldp_tlvs(bytes(eth.payload))
                summary = info.format_summary()
                if summary and summary not in seen_lldp_summaries:
                    seen_lldp_summaries.add(summary)
                    lldp_entries.append(info)
        if pkt.haslayer(ARP):
            counts["arp"] += 1

    sniffer = AsyncSniffer(iface=iface.name, prn=handle_pkt, store=False)
    try:
        sniffer.start()
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Memantau laju paket L2 pada {task.fields[iface]}..."),
            TimeElapsedColumn(),
            TextColumn("([green]{task.fields[pkts]} paket[/green])"),
            console=console,
        ) as progress:
            task = progress.add_task("storm", total=duration, iface=iface.name, pkts=0)
            for _ in range(duration):
                time.sleep(1)
                progress.update(task, advance=1, pkts=counts["total"])
    except Exception as exc:
        show_error(f"Gagal memantau traffic di {iface.name}: {exc}")
        return
    finally:
        if getattr(sniffer, "running", False):
            try:
                sniffer.stop()
            except Exception:
                pass

    total_pps = round(counts["total"] / duration, 1)
    bcast_pps = round(counts["broadcast"] / duration, 1)
    arp_pps = round(counts["arp"] / duration, 1)
    mcast_pps = round(counts["multicast"] / duration, 1)

    if bcast_pps >= 50 or arp_pps >= 30:
        verdict = "STORM / LOOPING TERDETEKSI"
        badge = status_badge("risk", verdict)
    elif bcast_pps >= 15 or arp_pps >= 10:
        verdict = "TRAFFIC TINGGI (PERIKSA)"
        badge = status_badge("warn", verdict)
    else:
        verdict = "NORMAL"
        badge = status_badge("safe", verdict)

    summary_tbl = Table(title=f"Hasil Analisis L2 Traffic ({iface.name}, {duration}s)", box=box.ROUNDED)
    summary_tbl.add_column("Metrik", style="bold")
    summary_tbl.add_column("Total Paket", justify="right")
    summary_tbl.add_column("Laju (pps)", justify="right")
    summary_tbl.add_row("Total Frame", str(counts["total"]), f"{total_pps} pps")
    summary_tbl.add_row("Broadcast (FF:FF...)", str(counts["broadcast"]), f"{bcast_pps} pps")
    summary_tbl.add_row("ARP Request/Reply", str(counts["arp"]), f"{arp_pps} pps")
    summary_tbl.add_row("Multicast", str(counts["multicast"]), f"{mcast_pps} pps")
    summary_tbl.add_row("Status Jaringan", "-", badge)
    console.print()
    console.print(summary_tbl)

    if lldp_entries:
        lldp_tbl = Table(title="Info Switch / VLAN / PoE (LLDP-MED)", box=box.ROUNDED)
        lldp_tbl.add_column("Switch", style="cyan")
        lldp_tbl.add_column("Port")
        lldp_tbl.add_column("VLAN (PVID)", justify="right")
        lldp_tbl.add_column("Daya PoE", justify="right")
        lldp_tbl.add_column("IP Manajemen")
        for info in lldp_entries:
            poe_str = f"{info.poe_watts:.1f} W" if info.poe_watts is not None else (info.poe_detail or "-")
            lldp_tbl.add_row(
                info.system_name or "-",
                info.port_id or "-",
                str(info.pvid_vlan) if info.pvid_vlan is not None else "-",
                poe_str,
                info.mgmt_ip or "-",
            )
        console.print(lldp_tbl)
    else:
        console.print("[dim]Tidak ada frame LLDP dari switch tertangkap selama pengukuran.[/dim]")

    export_rows: list[list[str]] = []
    if talkers:
        talker_tbl = Table(title="Top Pengirim Paket (MAC Talkers)", box=box.ROUNDED)
        talker_tbl.add_column("MAC Address", style="bold cyan")
        talker_tbl.add_column("Vendor")
        talker_tbl.add_column("Jumlah Paket", justify="right")
        for mac, cnt in talkers.most_common(5):
            vendor = lookup_oui_vendor(mac) or "-"
            talker_tbl.add_row(mac, vendor, str(cnt))
            export_rows.append([mac, vendor, str(cnt), f"{round(cnt / duration, 1)} pps", verdict])
        console.print(talker_tbl)

    export_report(
        module_name="storm_lldp_check",
        target=iface.name,
        headers=["MAC_Talker", "Vendor", "Jumlah_Paket", "Laju", "Status_Jaringan"],
        rows=export_rows or [["-", "-", "0", "0 pps", verdict]],
        summary_lines=[
            f"Interface: {iface.name} ({duration}s)",
            f"Total={total_pps} pps | Broadcast={bcast_pps} pps | ARP={arp_pps} pps | Multicast={mcast_pps} pps",
            f"Status: {verdict}",
            *[f"LLDP: {i.format_summary()}" for i in lldp_entries],
        ],
        title="Deteksi Broadcast Storm & LLDP PoE",
        session=session,
    )


def _ping_payload_df(target: str, payload_size: int) -> bool:
    """Uji ping dengan bit DF (Don't Fragment) untuk ukuran payload tertentu."""
    try:
        res = subprocess.run(
            ["ping", "-n", "-M", "do", "-c", "1", "-W", "1", "-s", str(payload_size), target],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def discover_path_mtu(target: str, min_payload: int = 548, max_payload: int = 1472) -> Optional[int]:
    """Cari MTU maksimum tanpa fragmentasi (PMTUD) menggunakan binary search ping DF."""
    if _ping_payload_df(target, max_payload):
        return max_payload + 28

    ok_small, _ = run_ping(target, count=1, timeout_sec=1)
    if not ok_small:
        return None

    low = min_payload
    high = max_payload - 1
    best = 0
    while low <= high:
        mid = (low + high) // 2
        if _ping_payload_df(target, mid):
            best = mid
            low = mid + 1
        else:
            high = mid - 1
    return (best + 28) if best > 0 else None


def parse_traceroute_output(raw: str) -> list[dict[str, str]]:
    """Parse output teks dari perintah traceroute -n."""
    hops: list[dict[str, str]] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("traceroute"):
            continue
        m = re.match(r"^(\d+)\s+(.+)$", stripped)
        if not m:
            continue
        hop_num = m.group(1)
        rest = m.group(2).strip()
        if rest.startswith("* *"):
            hops.append({"hop": hop_num, "ip": "*", "rtt": "Timeout"})
            continue
        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
        rtts = re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*ms", rest)
        hops.append(
            {
                "hop": hop_num,
                "ip": ip_m.group(1) if ip_m else rest.split()[0],
                "rtt": f"{rtts[0]} ms" if rtts else "-",
            }
        )
    return hops


def run_hop_trace(target: str, max_hops: int = 15) -> list[dict[str, str]]:
    """Lacak rute hop ke target via traceroute, atau fallback ping -t <ttl> jika belum terpasang."""
    if shutil.which("traceroute") is not None:
        try:
            res = subprocess.run(
                ["traceroute", "-n", "-w", "1", "-q", "2", "-m", str(max_hops), target],
                capture_output=True,
                text=True,
                check=False,
                timeout=max_hops * 2 + 5,
            )
            parsed = parse_traceroute_output(res.stdout)
            if parsed:
                return parsed
        except (OSError, subprocess.TimeoutExpired):
            pass

    hops: list[dict[str, str]] = []
    for ttl in range(1, max_hops + 1):
        try:
            res = subprocess.run(
                ["ping", "-n", "-t", str(ttl), "-c", "1", "-W", "1", target],
                capture_output=True,
                text=True,
                check=False,
                timeout=3,
            )
            out = f"{res.stdout}\n{res.stderr}"
            from_m = re.search(r"From\s+(\d+\.\d+\.\d+\.\d+)", out, re.IGNORECASE)
            time_m = re.search(r"time=([0-9]+(?:\.[0-9]+)?)\s*ms", out)
            if res.returncode == 0:
                reply_m = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", out, re.IGNORECASE)
                hop_ip = reply_m.group(1) if reply_m else target
                hops.append({"hop": str(ttl), "ip": hop_ip, "rtt": f"{time_m.group(1)} ms" if time_m else "OK"})
                break
            if from_m:
                hops.append({"hop": str(ttl), "ip": from_m.group(1), "rtt": "TTL exceeded"})
            else:
                hops.append({"hop": str(ttl), "ip": "*", "rtt": "Timeout"})
        except (OSError, subprocess.TimeoutExpired):
            hops.append({"hop": str(ttl), "ip": "*", "rtt": "Timeout"})
    return hops


def parse_iperf3_json(raw_json: str) -> dict[str, object]:
    """Ekstrak ringkasan throughput Mbps & retransmits dari output JSON `iperf3 -J`."""
    data = json.loads(raw_json)
    if "error" in data and data["error"]:
        return {"ok": False, "error": str(data["error"])}
    end = data.get("end") or {}
    sum_sent = end.get("sum_sent") or {}
    sum_recv = end.get("sum_received") or {}
    sent_mbps = round(float(sum_sent.get("bits_per_second", 0.0)) / 1_000_000.0, 2)
    recv_mbps = round(float(sum_recv.get("bits_per_second", 0.0)) / 1_000_000.0, 2)
    retransmits = int(sum_sent.get("retransmits", 0))
    return {
        "ok": True,
        "sent_mbps": sent_mbps,
        "recv_mbps": recv_mbps,
        "retransmits": retransmits,
    }


def run_advanced_path_diagnostics(session: SessionState) -> None:
    """Modul 24: Diagnostik Jalur Lanjutan (Cek MTU, Traceroute Hop & iperf3 Throughput)."""
    show_module_header(
        "Modul 24: Diagnostik Jalur Lanjutan (MTU, Traceroute & iperf3)",
        "Menemukan fragmentasi MTU lintas VLAN/VPN, melacak hop router, & uji throughput kabel",
    )
    if not require_binaries("ping"):
        return

    topo = get_network_topology()
    default_target = topo.default_gateway or "8.8.8.8"
    target = prompt_text("Masukkan IP / host tujuan (mis. IP NVR lintas VLAN / Gateway / Server)", default=default_target)

    with console.status(f"[cyan]Menguji Path MTU & Traceroute menuju {target}...[/cyan]", spinner="dots"):
        mtu = discover_path_mtu(target)
        hops = run_hop_trace(target, max_hops=15)

    if mtu is None:
        mtu_label = "[red]Tidak terjangkau / ICMP diblokir[/red]"
        mtu_note = "Pastikan target membalas ICMP untuk uji MTU"
        mtu_txt = "N/A"
    elif mtu >= 1500:
        mtu_label = f"[bold green]{mtu} bytes (Normal)[/bold green]"
        mtu_note = "Tidak ada pemotongan paket Ethernet standar"
        mtu_txt = f"{mtu} bytes"
    else:
        mtu_label = f"[bold yellow]{mtu} bytes (Terfragmentasi / Terbatas)[/bold yellow]"
        mtu_note = f"MTU < 1500! Atur MTU/MSS kamera/VPN <= {mtu} agar stream RTSP tidak patah"
        mtu_txt = f"{mtu} bytes"

    mtu_tbl = Table(title=f"Hasil Path MTU Discovery -> {target}", box=box.ROUNDED)
    mtu_tbl.add_column("Parameter", style="bold")
    mtu_tbl.add_column("Hasil")
    mtu_tbl.add_column("Keterangan")
    mtu_tbl.add_row("Max Path MTU", mtu_label, mtu_note)
    console.print()
    console.print(mtu_tbl)

    hop_tbl = Table(title=f"Jejak Hop Rute -> {target}", box=box.ROUNDED)
    hop_tbl.add_column("Hop", style="cyan", justify="right")
    hop_tbl.add_column("IP Router / Host", style="bold")
    hop_tbl.add_column("Latency / Status")

    export_rows: list[list[str]] = [["MTU", target, mtu_txt, mtu_note]]
    for h in hops:
        hop_tbl.add_row(h["hop"], h["ip"], h["rtt"])
        export_rows.append([f"Hop {h['hop']}", h["ip"], h["rtt"], "-"])
    console.print(hop_tbl)

    if not session.non_interactive and prompt_confirm(
        f"Jalankan uji throughput TCP iperf3 ke {target} (butuh 'iperf3 -s' aktif di tujuan)?",
        default=False,
    ):
        if require_binaries("iperf3"):
            try:
                with console.status(f"[cyan]Menjalankan iperf3 ke {target} (5 detik)...[/cyan]"):
                    ip_res = subprocess.run(
                        ["iperf3", "-c", target, "-t", "5", "-J"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                parsed = parse_iperf3_json(ip_res.stdout) if ip_res.stdout.strip() else {"ok": False, "error": ip_res.stderr.strip() or "Output kosong"}
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
                parsed = {"ok": False, "error": str(exc)}

            if parsed.get("ok"):
                show_success(
                    f"Upload (Send): [bold]{parsed['sent_mbps']} Mbps[/bold] | "
                    f"Download (Recv): [bold]{parsed['recv_mbps']} Mbps[/bold] | "
                    f"TCP Retransmits: {parsed['retransmits']}",
                    title="Hasil iperf3 Throughput",
                )
                export_rows.append(
                    ["iperf3", target, f"Send={parsed['sent_mbps']} Mbps / Recv={parsed['recv_mbps']} Mbps", f"Retransmits={parsed['retransmits']}"]
                )
            else:
                show_error(f"Uji iperf3 gagal: {parsed.get('error')}")

    export_report(
        module_name="advanced_path_diag",
        target=target,
        headers=["Tipe", "Target_Hop", "Nilai", "Keterangan"],
        rows=export_rows,
        summary_lines=[
            f"Target: {target}",
            f"Max Path MTU: {mtu_txt}",
            f"Total Hop Tercatat: {len(hops)}",
        ],
        title="Diagnostik Jalur Lanjutan (MTU & Hop)",
        session=session,
    )
