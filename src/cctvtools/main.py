"""Entry point utama CLI cctvtools: auto-sudo, CLI flags, header topologi & menu 1-31."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, Optional

from rich import box
from rich.panel import Panel
from rich.table import Table

from cctvtools import __version__
from cctvtools.modules import (
    ai_advisor,
    cctv_troubleshoot,
    device_cut,
    ip_scanner,
    lab_gateway,
    lan_monitor,
    net_troubleshoot,
    planning_tools,
    security_audit,
    segment_sniffer,
)
from cctvtools.utils.network import (
    OPTIONAL_ARCH_DEPENDENCIES,
    find_missing_dependencies,
    format_pacman_install_cmd,
    get_network_topology,
)
from cctvtools.utils.session import SessionState
from cctvtools.utils.ui import (
    console,
    pause_enter,
    prompt_confirm,
    prompt_text,
    show_error,
    show_warning,
)

ModuleRunner = Callable[[SessionState], object]

MENU_DISPATCH: dict[int, ModuleRunner] = {
    1: segment_sniffer.run_module,
    2: ip_scanner.run_quick_scan,
    3: ip_scanner.run_deep_cctv_scan,
    4: ip_scanner.run_single_ip_check,
    5: cctv_troubleshoot.run_onvif_discovery,
    6: cctv_troubleshoot.run_rtsp_check,
    7: net_troubleshoot.run_ip_conflict_check,
    8: net_troubleshoot.run_multi_ping_watchdog,
    9: net_troubleshoot.run_dhcp_discover,
    10: net_troubleshoot.run_cable_and_path_check,
    11: security_audit.run_insecure_port_audit,
    12: security_audit.run_rtsp_onvif_auth_audit,
    13: security_audit.run_upnp_audit,
    14: security_audit.run_tls_audit,
    15: security_audit.run_firmware_inventory,
    16: security_audit.run_segmentation_check,
    17: cctv_troubleshoot.run_vendor_discovery,
    18: cctv_troubleshoot.run_ntp_time_audit,
    19: net_troubleshoot.run_storm_and_lldp_check,
    20: planning_tools.run_storage_bandwidth_calculator,
    21: planning_tools.run_handover_report_generator,
    22: ai_advisor.run_module,
    23: cctv_troubleshoot.run_onvif_mass_config,
    24: net_troubleshoot.run_advanced_path_diagnostics,
    25: planning_tools.run_baseline_diff,
    26: planning_tools.run_ip_plan_builder,
    27: lan_monitor.run_lan_device_identifier,
    28: lan_monitor.run_live_lan_watcher,
    29: lan_monitor.run_arp_guard,
    30: lab_gateway.run_module,
    31: device_cut.run_module,
}


def build_arg_parser() -> argparse.ArgumentParser:
    """Bangun parser argumen CLI untuk mode cepat non-interaktif."""
    parser = argparse.ArgumentParser(
        prog="cctvtools",
        description="All-in-one CLI toolkit untuk teknisi CCTV jaringan di Arch Linux.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"cctvtools {__version__}")
    parser.add_argument(
        "--check-deps",
        action="store_true",
        help="Periksa dependensi sistem Arch Linux dan keluar.",
    )
    parser.add_argument(
        "--quick",
        nargs="?",
        const="__AUTO__",
        metavar="CIDR",
        help="Jalankan Quick Scan (opsional CIDR, default subnet lokal aktif).",
    )
    parser.add_argument(
        "--deep",
        nargs="?",
        const="__AUTO__",
        metavar="CIDR",
        help="Jalankan Deep CCTV Scan (opsional CIDR, default subnet lokal aktif).",
    )
    parser.add_argument(
        "--check-ip",
        metavar="IP",
        help="Cek 1 alamat IP spesifik (ARP, ICMP, & port).",
    )
    parser.add_argument(
        "--onvif",
        nargs="?",
        const="__AUTO__",
        metavar="IFACE",
        help="Jalankan ONVIF WS-Discovery multicast (opsional nama interface).",
    )
    parser.add_argument(
        "--vendor",
        nargs="?",
        const="__AUTO__",
        metavar="IFACE",
        help="Jalankan discovery Hikvision SADP & Dahua DHDiscover.",
    )
    parser.add_argument(
        "--cable",
        nargs="?",
        const="__AUTO__",
        metavar="IFACE",
        help="Jalankan cek fisik kabel ethtool + error counter & jalur.",
    )
    parser.add_argument(
        "--compare-baseline",
        metavar="SITE",
        help="Bandingkan kondisi jaringan sekarang dengan baseline tersimpan (exit code 2 jika ada perubahan).",
    )
    parser.add_argument(
        "--lan-id",
        nargs="?",
        const="__AUTO__",
        metavar="CIDR",
        help="Identifikasi seluruh perangkat LAN via OUI + mDNS + NetBIOS (opsional CIDR).",
    )
    parser.add_argument(
        "--watch-lan",
        nargs="?",
        const="__AUTO__",
        metavar="CIDR",
        help="Pantau perangkat LAN masuk/keluar/ubah MAC secara live (opsional CIDR).",
    )
    parser.add_argument(
        "--arp-guard",
        nargs="?",
        const="__AUTO__",
        metavar="IFACE",
        help="Pantau anomali ARP spoofing secara pasif pada interface (opsional IFACE).",
    )
    parser.add_argument(
        "--cut",
        nargs="?",
        const="__AUTO__",
        metavar="TARGET",
        help=(
            "Modul 31 Device Cut (ARP spoof): tanpa TARGET = alur status koneksi + scan & cut interaktif; "
            "TARGET = IP / nomor / nama / vendor (`cut cctv`) untuk langsung cut."
        ),
    )
    parser.add_argument(
        "--cut-iface",
        metavar="IFACE",
        default=None,
        help="Paksa interface untuk --cut (default: interface rute aktif).",
    )
    parser.add_argument(
        "--cut-duration",
        type=float,
        default=0.0,
        metavar="DETIK",
        help="Durasi cut otomatis sebelum ARP dipulihkan pada --cut TARGET (0 = tunggu Enter/Ctrl+C).",
    )
    parser.add_argument(
        "--export",
        choices=("csv", "txt"),
        default=None,
        help="Ekspor otomatis hasil mode CLI ke ~/cctvtools_reports/ dalam format csv atau txt.",
    )
    return parser


def ensure_root_privileges() -> None:
    """Deteksi jika tidak berjalan sebagai root dan eksekusi ulang via sudo (khusus POSIX)."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() == 0:
        return

    console.print("[yellow]Hak akses root diperlukan untuk pemindaian ARP/Layer-2/ethtool. Meminta sudo...[/yellow]")
    try:
        os.execvp("sudo", ["sudo", sys.executable, "-m", "cctvtools.main", *sys.argv[1:]])
    except OSError as exc:
        show_error(
            f"Gagal menjalankan sudo otomatis: {exc}\n"
            "Jalankan manual dengan perintah: [bold]sudo cctvtools[/bold]"
        )
        sys.exit(1)


def render_topology_header(session: SessionState) -> None:
    """Tampilkan panel auto-discovery topologi jaringan saat ini di bagian atas layar."""
    topo = get_network_topology()

    if topo.interfaces:
        iface_lines: list[str] = []
        ip_lines: list[str] = []
        for iface in topo.interfaces:
            state_tag = "[green]UP[/green]" if iface.is_up else f"[dim]{iface.operstate}[/dim]"
            chosen_tag = " [cyan]*[/cyan]" if iface.name == session.selected_interface else ""
            iface_lines.append(f"[bold]{iface.name}[/bold] ({iface.media_label}) [{state_tag}]{chosen_tag}")
            if iface.ipv4_cidrs:
                ip_lines.append(f"{iface.name}: [cyan]{', '.join(iface.ipv4_cidrs)}[/cyan]")
            elif iface.is_up:
                ip_lines.append(f"{iface.name}: [dim](Belum ada IP)[/dim]")
        iface_summary = "  |  ".join(iface_lines)
        ip_summary = "  |  ".join(ip_lines) if ip_lines else "-"
    else:
        iface_summary = "[red]Tidak ada interface aktif terdeteksi[/red]"
        ip_summary = "-"

    gw_summary = (
        f"[yellow]{topo.default_gateway}[/yellow] (via {topo.default_interface})"
        if topo.default_gateway
        else "[dim]Tidak ada gateway default[/dim]"
    )
    vlan_summary = ", ".join(topo.vlan_hints[:4]) if topo.vlan_hints else "[dim]Tidak terdeteksi[/dim]"
    if len(topo.vlan_hints) > 4:
        vlan_summary += f" (+{len(topo.vlan_hints) - 4} lagi)"

    cache_parts: list[str] = []
    if session.last_cctv_hosts:
        cache_parts.append(f"{len(session.last_cctv_hosts)} CCTV")
    if session.last_alive_hosts:
        cache_parts.append(f"{len(session.last_alive_hosts)} IP aktif")
    if session.report_sections:
        cache_parts.append(f"{len(session.report_sections)} laporan sesi")
    if session.added_temp_ips:
        cache_parts.append(f"[yellow]{len(session.added_temp_ips)} IP sementara[/yellow]")
    if session.pinned_arp_entries:
        cache_parts.append(f"[yellow]{len(session.pinned_arp_entries)} ARP statis[/yellow]")
    if session.lab_nft_active or session.active_lab_tc_ifaces:
        cache_parts.append("[yellow]Gateway Lab aktif[/yellow]")
    cache_line = f"\n[bold]Cache Sesi       :[/bold] {', '.join(cache_parts)}" if cache_parts else ""

    content = (
        f"[bold]Interface        :[/bold] {iface_summary}\n"
        f"[bold]IP Laptop/Subnet :[/bold] {ip_summary}\n"
        f"[bold]Gateway Default  :[/bold] {gw_summary}\n"
        f"[bold]VLAN / Rute Lain :[/bold] {vlan_summary}"
        f"{cache_line}"
    )

    console.print(
        Panel(
            content,
            title=f"[bold cyan]CCTV TOOLS v{__version__}[/bold cyan] [dim](Arch Linux Field Toolkit)[/dim]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )


def render_main_menu() -> None:
    """Tampilkan daftar menu bernomor 1-31 dalam 5 kategori + 0 keluar."""
    table = Table(box=box.ROUNDED, show_header=False, expand=True, border_style="blue")
    table.add_column("Kiri", ratio=1)
    table.add_column("Kanan", ratio=1)

    cat_left = (
        "[bold cyan][A] Deteksi Segmen & Pemetaan IP[/bold cyan]\n"
        "  [cyan][ 1][/cyan] Blind Segment Sniffer, Preset Pabrik & Auto-Sync\n"
        "  [cyan][ 2][/cyan] Quick Scan (Subnet)\n"
        "  [cyan][ 3][/cyan] Deep CCTV Scan (Subnet)\n"
        "  [cyan][ 4][/cyan] Cek 1 IP Spesifik\n"
        "  [cyan][25][/cyan] Baseline Snapshot & Diff (Before vs After)\n"
        "  [cyan][27][/cyan] Identifikasi Perangkat LAN (OUI + mDNS + NetBIOS)\n"
        "\n"
        "[bold cyan][B] Troubleshooting CCTV[/bold cyan]\n"
        "  [cyan][ 5][/cyan] ONVIF / Broadcast Discovery (3702)\n"
        "  [cyan][ 6][/cyan] RTSP Stream Check (+ ffprobe & Snapshot)\n"
        "  [cyan][17][/cyan] Discovery Vendor (SADP Pro Hikvision & Dahua)\n"
        "  [cyan][18][/cyan] Audit Sinkronisasi Jam Kamera (NTP)\n"
        "  [cyan][23][/cyan] ONVIF Mass Config (Stream URI, Sync Jam, Reboot)\n"
        "\n"
        "[bold cyan][C] Troubleshooting Jaringan & Fisik Kabel[/bold cyan]\n"
        "  [cyan][ 7][/cyan] Deteksi IP Conflict (ARP Duplicate)\n"
        "  [cyan][ 8][/cyan] Multi-Ping Monitor (Live Watchdog)\n"
        "  [cyan][ 9][/cyan] Cek DHCP Server & Pool\n"
        "  [cyan][10][/cyan] Cek Fisik Kabel (ethtool / Error Counter) & Jalur\n"
        "  [cyan][19][/cyan] Deteksi Broadcast Storm & PoE/VLAN LLDP\n"
        "  [cyan][24][/cyan] Diagnostik Jalur Lanjutan (MTU, Traceroute, iperf3)\n"
        "  [cyan][28][/cyan] Live LAN Device Watcher (Masuk/Keluar/Ubah MAC)"
    )

    cat_right = (
        "[bold cyan][D] Audit Keamanan & Hardening Jaringan[/bold cyan]\n"
        "  [cyan][11][/cyan] Audit Port Tidak Aman (21,22,23,69,161)\n"
        "  [cyan][12][/cyan] Cek Autentikasi RTSP & ONVIF\n"
        "  [cyan][13][/cyan] Cek Eksposur UPnP (UDP 1900)\n"
        "  [cyan][14][/cyan] Audit Enkripsi SSL/TLS (443, 8443)\n"
        "  [cyan][15][/cyan] Inventaris Versi Service & Firmware\n"
        "  [cyan][16][/cyan] Cek Segmentasi / Isolasi Jaringan\n"
        "  [cyan][29][/cyan] ARP Guard / Anti-Spoof Defender (Pasif & ARP Statis)\n"
        "  [cyan][30][/cyan] Gateway Lab: Firewall & QoS Lokal (nftables / tc)\n"
        "  [cyan][31][/cyan] Device Cut (ARP Spoof) + Auto-Restore\n"
        "\n"
        "[bold cyan][E] Perencanaan, Serah Terima & AI[/bold cyan]\n"
        "  [cyan][20][/cyan] Kalkulator Storage HDD & Bandwidth NVR\n"
        "  [cyan][26][/cyan] Perencana Alokasi IP Otomatis (IP Plan Builder)\n"
        "  [cyan][21][/cyan] Export Rekap Gabungan Serah Terima (.md/.html)\n"
        "  [cyan][22][/cyan] AI Field Advisor & Kelola Gemini API Key\n"
        "\n"
        "[bold red][ 0][/bold red] Keluar dari CCTV TOOLS"
    )

    table.add_row(cat_left, cat_right)
    console.print(table)


def show_startup_dependency_notice() -> None:
    """Berikan peringatan di awal jika ada utilitas Arch Linux yang belum terpasang."""
    missing = find_missing_dependencies()
    if missing:
        missing_list = ", ".join(missing.keys())
        install_cmd = format_pacman_install_cmd(list(missing.values()))
        show_warning(
            f"Beberapa utilitas sistem belum terpasang: [bold]{missing_list}[/bold]\n"
            f"Instal semua dependensi wajib dengan: [bold cyan]{install_cmd}[/bold cyan]\n"
            "[dim](Modul lain tetap dapat dijalankan; modul terkait akan memberi tahu saat dipilih).[/dim]",
            title="Cek Dependensi Arch Linux",
        )

    opt_missing = find_missing_dependencies(list(OPTIONAL_ARCH_DEPENDENCIES.keys()))
    if opt_missing:
        missing_pkgs = ", ".join(dict.fromkeys(opt_missing.values()))
        console.print(
            f"[dim]Info opsional: Paket '{missing_pkgs}' belum terpasang "
            f"(dipakai fitur opsional ffprobe/snapshot, traceroute, iperf3, atau nftables Gateway Lab).[/dim]"
        )


def run_cli_mode(args: argparse.Namespace) -> Optional[int]:
    """Jalankan mode CLI non-interaktif bila ada flag aksi. Kembalikan exit code atau None."""
    has_action = any(
        [
            args.quick is not None,
            args.deep is not None,
            args.check_ip is not None,
            args.onvif is not None,
            args.vendor is not None,
            args.cable is not None,
            args.compare_baseline is not None,
            args.lan_id is not None,
            args.watch_lan is not None,
            args.arp_guard is not None,
            args.cut is not None,
        ]
    )
    if not has_action:
        return None

    session = SessionState(non_interactive=True, auto_export_fmt=args.export)
    try:
        if args.quick is not None:
            cidr = None if args.quick == "__AUTO__" else args.quick
            ip_scanner.run_quick_scan(session, target_cidr=cidr)
            return 0
        if args.deep is not None:
            cidr = None if args.deep == "__AUTO__" else args.deep
            ip_scanner.run_deep_cctv_scan(session, target_cidr=cidr)
            return 0
        if args.check_ip is not None:
            ip_scanner.run_single_ip_check(session, target_ip_arg=args.check_ip)
            return 0
        if args.onvif is not None:
            cctv_troubleshoot.run_onvif_discovery(session, iface_name=args.onvif)
            return 0
        if args.vendor is not None:
            cctv_troubleshoot.run_vendor_discovery(session, iface_name=args.vendor)
            return 0
        if args.cable is not None:
            net_troubleshoot.run_cable_and_path_check(session, iface_name=args.cable)
            return 0
        if args.compare_baseline is not None:
            return planning_tools.run_baseline_diff(session, cli_site=args.compare_baseline)
        if args.lan_id is not None:
            cidr = None if args.lan_id == "__AUTO__" else args.lan_id
            lan_monitor.run_lan_device_identifier(session, target_cidr=cidr)
            return 0
        if args.watch_lan is not None:
            cidr = None if args.watch_lan == "__AUTO__" else args.watch_lan
            lan_monitor.run_live_lan_watcher(session, target_cidr=cidr)
            return 0
        if args.arp_guard is not None:
            lan_monitor.run_arp_guard(session, iface_name=args.arp_guard)
            return 0
        if args.cut is not None:
            duration = args.cut_duration if args.cut_duration and args.cut_duration > 0 else None
            if args.cut == "__AUTO__":
                interactive_session = SessionState(auto_export_fmt=args.export)
                device_cut.run_device_cut(interactive_session, iface_name=args.cut_iface)
            else:
                device_cut.run_device_cut(
                    session,
                    target_ip=args.cut,
                    duration=duration,
                    iface_name=args.cut_iface,
                )
            return 0
    except KeyboardInterrupt:
        console.print("\n[yellow]Eksekusi dibatalkan oleh pengguna (Ctrl+C).[/yellow]")
        return 130
    return 0


def run_interactive_loop() -> None:
    """Loop utama aplikasi CLI."""
    session = SessionState()
    show_startup_dependency_notice()

    while True:
        console.print()
        render_topology_header(session)
        render_main_menu()

        try:
            raw = prompt_text("Pilih nomor menu (0–31)")
        except KeyboardInterrupt:
            console.print("\n[yellow]Gunakan pilihan 0 untuk keluar.[/yellow]")
            continue
        except EOFError:
            break

        if not raw.isdigit():
            console.print("[red]Masukkan angka menu yang valid (0–31).[/red]")
            continue

        choice = int(raw)
        if choice == 0:
            if session.added_temp_ips:
                console.print(
                    f"\n[yellow]Perhatian:[/yellow] Masih ada {len(session.added_temp_ips)} IP sementara "
                    "dari Modul 1 yang aktif di interface Anda."
                )
                if prompt_confirm("Jalankan Restore 1 Klik sebelum keluar?", default=True):
                    try:
                        segment_sniffer._run_restore_flow(session)
                    except KeyboardInterrupt:
                        console.print("\n[yellow]Restore dibatalkan.[/yellow]")
            if session.pinned_arp_entries:
                console.print(
                    f"\n[yellow]Perhatian:[/yellow] Masih ada {len(session.pinned_arp_entries)} entri ARP statis "
                    "dari Modul 29 (ARP Guard) yang dikunci."
                )
                if prompt_confirm("Pulihkan entri ARP statis ke mode dinamis sebelum keluar?", default=True):
                    lan_monitor.restore_pinned_arp_entries(session)
            if session.lab_nft_active or session.active_lab_tc_ifaces or session.initial_ip_forward is not None:
                console.print(
                    "\n[yellow]Perhatian:[/yellow] Masih ada aturan Gateway Lab (Modul 30: nftables/tc/ip_forward) yang aktif."
                )
                if prompt_confirm("Hapus aturan Gateway Lab sebelum keluar?", default=True):
                    lab_gateway.cleanup_lab_gateway(session)
            console.print("[cyan]Terima kasih telah menggunakan CCTV TOOLS. Sampai jumpa di lapangan![/cyan]")
            break

        runner = MENU_DISPATCH.get(choice)
        if runner is None:
            console.print("[red]Menu tidak ditemukan. Pilih 0 sampai 31.[/red]")
            continue

        try:
            runner(session)
        except KeyboardInterrupt:
            console.print("\n[yellow]Proses dibatalkan oleh pengguna (Ctrl+C). Kembali ke menu utama...[/yellow]")
        except Exception as exc:  # noqa: BLE001 - jaga aplikasi lapangan tidak keluar mendadak
            show_error(f"Terjadi kesalahan tak terduga pada modul: {exc}")

        try:
            pause_enter()
        except (KeyboardInterrupt, EOFError):
            console.print()


def main() -> None:
    """Entry point CLI cctvtools."""
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.check_deps:
        missing = find_missing_dependencies()
        if not missing:
            console.print("[green]Semua dependensi sistem wajib Arch Linux sudah terpasang.[/green]")
            sys.exit(0)
        console.print(f"[red]Dependensi kurang:[/red] {', '.join(missing.keys())}")
        console.print(f"Jalankan: [cyan]{format_pacman_install_cmd(list(missing.values()))}[/cyan]")
        sys.exit(1)

    ensure_root_privileges()
    cli_code = run_cli_mode(args)
    if cli_code is not None:
        sys.exit(cli_code)

    run_interactive_loop()


if __name__ == "__main__":
    main()
