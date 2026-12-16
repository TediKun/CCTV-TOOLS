"""Modul 20 & 21: Kalkulator Storage/Bandwidth NVR dan Export Laporan Gabungan Serah Terima."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
import json
from pathlib import Path
from typing import Optional

from rich import box
from rich.table import Table

from cctvtools.modules.ai_advisor import generate_bast_executive_summary
from cctvtools.utils.exporter import (
    export_combined_handover_report,
    export_report,
    sanitize_filename_token,
)
from cctvtools.utils.gemini_client import GeminiError, collect_gemini_keys
from cctvtools.utils.network import (
    get_network_topology,
    ip_sort_key,
    require_binaries,
    select_subnet_target,
)
from cctvtools.utils.nmap_parser import NmapExecutionError, parse_nmap_hosts, run_nmap_xml
from cctvtools.utils.session import (
    HostRecord,
    SessionState,
    apply_user_ownership,
    resolve_real_user_home,
)
from cctvtools.utils.ui import (
    console,
    expand_ip_tokens,
    prompt_confirm,
    prompt_int,
    prompt_text,
    show_error,
    show_module_header,
    show_success,
    show_warning,
    status_badge,
)

BITRATE_PRESETS: list[tuple[str, float]] = [
    ("2MP (1080p) — H.265 / H.265+ (1536 kbps)", 1536.0),
    ("4MP (2K)    — H.265 / H.265+ (2560 kbps)", 2560.0),
    ("8MP (4K)    — H.265 / H.265+ (4096 kbps)", 4096.0),
    ("2MP (1080p) — H.264 (3072 kbps)", 3072.0),
    ("4MP (2K)    — H.264 (5120 kbps)", 5120.0),
]


@dataclass
class StorageEstimate:
    """Hasil kalkulasi kebutuhan bandwidth jaringan & kapasitas HDD NVR."""

    cameras: int
    bitrate_kbps: float
    hours_per_day: int
    retention_days: int
    overhead_pct: float
    total_bandwidth_mbps: float
    gb_per_day: float
    total_tb_decimal: float
    total_tib_binary: float
    recommended_uplink: str


def calculate_storage_and_bandwidth(
    cameras: int,
    bitrate_kbps: float,
    hours_per_day: int = 24,
    retention_days: int = 30,
    overhead_pct: float = 10.0,
) -> StorageEstimate:
    """Hitung bandwidth total (Mbps) & estimasi HDD NVR (TB desimal + TiB biner)."""
    total_kbps = cameras * bitrate_kbps
    total_mbps = round(total_kbps / 1000.0, 2)

    # 1 kbps = 1000 bit/s = 125 byte/s -> * 3600 * hours / 1e9 = GB desimal per hari
    raw_bytes_per_day = (total_kbps * 1000.0 / 8.0) * 3600.0 * hours_per_day
    factor = 1.0 + (overhead_pct / 100.0)
    total_bytes = raw_bytes_per_day * retention_days * factor

    gb_per_day = round((raw_bytes_per_day * factor) / 1_000_000_000.0, 2)
    total_tb_decimal = round(total_bytes / 1_000_000_000_000.0, 2)
    total_tib_binary = round(total_bytes / (1024**4), 2)

    if total_mbps >= 75.0:
        uplink = "WAJIB Gigabit (1000Mbps) / PoE Uplink Gigabit"
    elif total_mbps >= 45.0:
        uplink = "Disarankan Gigabit (1000Mbps) untuk headroom"
    else:
        uplink = "Uplink 100Mbps mencukupi (Gigabit lebih baik)"

    return StorageEstimate(
        cameras=cameras,
        bitrate_kbps=bitrate_kbps,
        hours_per_day=hours_per_day,
        retention_days=retention_days,
        overhead_pct=overhead_pct,
        total_bandwidth_mbps=total_mbps,
        gb_per_day=gb_per_day,
        total_tb_decimal=total_tb_decimal,
        total_tib_binary=total_tib_binary,
        recommended_uplink=uplink,
    )


def run_storage_bandwidth_calculator(session: SessionState) -> None:
    """Modul 20: Kalkulator Storage HDD & Bandwidth NVR offline untuk teknisi lapangan."""
    show_module_header(
        "Modul 20: Kalkulator Storage HDD & Bandwidth NVR",
        "Menghitung kebutuhan kapasitas harddisk NVR (TB/TiB) dan beban uplink switch jaringan",
    )

    default_cams = len(session.last_cctv_hosts) if session.last_cctv_hosts else 8
    cameras = prompt_int("Jumlah kamera", 1, 1024, default=default_cams)

    menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    for idx, (label, _) in enumerate(BITRATE_PRESETS, start=1):
        menu.add_row(f"[cyan][{idx}][/cyan]", label)

    next_idx = len(BITRATE_PRESETS) + 1
    avg_measured = None
    if session.last_measured_bitrates_kbps:
        avg_measured = round(
            sum(session.last_measured_bitrates_kbps) / len(session.last_measured_bitrates_kbps),
            1,
        )
        menu.add_row(
            f"[cyan][{next_idx}][/cyan]",
            f"Gunakan rata-rata hasil ffprobe sesi ini ({avg_measured} kbps)",
        )
        manual_idx = next_idx + 1
    else:
        manual_idx = next_idx

    menu.add_row(f"[cyan][{manual_idx}][/cyan]", "Input bitrate manual per kamera (kbps)")
    console.print(menu)

    pick = prompt_int("Pilih profil bitrate per kamera", 1, manual_idx, default=1)
    if pick <= len(BITRATE_PRESETS):
        bitrate_kbps = BITRATE_PRESETS[pick - 1][1]
    elif avg_measured is not None and pick == next_idx:
        bitrate_kbps = avg_measured
    else:
        bitrate_kbps = float(prompt_int("Masukkan bitrate per kamera (kbps)", 128, 50000, default=2048))

    hours_per_day = prompt_int("Jam rekam aktif per hari (24=continuous, 12=motion est.)", 1, 24, default=24)
    retention_days = prompt_int("Target hari penyimpanan (retensi)", 1, 365, default=30)
    overhead_pct = float(prompt_int("Cadangan overhead format/NVR (%)", 0, 50, default=10))

    est = calculate_storage_and_bandwidth(
        cameras=cameras,
        bitrate_kbps=bitrate_kbps,
        hours_per_day=hours_per_day,
        retention_days=retention_days,
        overhead_pct=overhead_pct,
    )

    res_table = Table(title="Hasil Estimasi Storage & Bandwidth NVR", box=box.ROUNDED)
    res_table.add_column("Parameter", style="bold")
    res_table.add_column("Nilai Estimasi", style="cyan")
    res_table.add_row("Konfigurasi Kamera", f"{est.cameras} kamera @ {est.bitrate_kbps:.0f} kbps ({est.hours_per_day} jam/hari)")
    res_table.add_row("Total Bandwidth Masuk NVR", f"[bold green]{est.total_bandwidth_mbps} Mbps[/bold green]")
    res_table.add_row("Rekomendasi Uplink Switch", est.recommended_uplink)
    res_table.add_row("Konsumsi Storage / Hari", f"{est.gb_per_day} GB / hari")
    res_table.add_row(
        f"Kebutuhan HDD ({est.retention_days} hari, +{est.overhead_pct:.0f}%)",
        f"[bold yellow]{est.total_tb_decimal} TB[/bold yellow] (label pabrikan)  /  [bold]{est.total_tib_binary} TiB[/bold] (kapasitas terbaca NVR)",
    )
    console.print()
    console.print(res_table)

    export_report(
        module_name="kalkulator_storage",
        target=f"{cameras}cam_{retention_days}hari",
        headers=["Parameter", "Hasil"],
        rows=[
            ["Jumlah Kamera", str(est.cameras)],
            ["Bitrate per Kamera", f"{est.bitrate_kbps:.0f} kbps"],
            ["Durasi Rekam", f"{est.hours_per_day} jam/hari x {est.retention_days} hari (+{est.overhead_pct:.0f}%)"],
            ["Total Bandwidth", f"{est.total_bandwidth_mbps} Mbps"],
            ["Rekomendasi Uplink", est.recommended_uplink],
            ["Konsumsi per Hari", f"{est.gb_per_day} GB"],
            ["Estimasi HDD (Label Pabrikan)", f"{est.total_tb_decimal} TB"],
            ["Estimasi HDD (Terbaca NVR)", f"{est.total_tib_binary} TiB"],
        ],
        summary_lines=[
            f"{est.cameras} kamera @ {est.bitrate_kbps:.0f} kbps selama {est.retention_days} hari",
            f"Bandwidth={est.total_bandwidth_mbps} Mbps | Storage={est.total_tb_decimal} TB ({est.total_tib_binary} TiB)",
        ],
        title="Kalkulator Storage HDD & Bandwidth NVR",
        session=session,
    )


def run_handover_report_generator(session: SessionState) -> None:
    """Modul 21: Export Rekap Gabungan Serah Terima (Markdown & HTML) dari seluruh sesi."""
    show_module_header(
        "Modul 21: Export Rekap Gabungan Serah Terima (BAST)",
        "Menggabungkan seluruh hasil scan, kabel, discovery, & audit sesi ke 1 laporan rapi (.md / .html)",
    )

    if not session.report_sections and not session.last_alive_hosts and not session.last_cctv_hosts:
        show_warning(
            "Belum ada modul scan/audit yang dijalankan pada sesi ini.\n"
            "Jalankan minimal satu modul (misal Deep CCTV Scan, ONVIF, RTSP, atau Audit Keamanan) terlebih dahulu."
        )
        return

    # Jika pengguna sudah scan tapi belum mengekspor modul, tambahkan daftar inventaris sesi otomatis
    if not session.report_sections and (session.last_cctv_hosts or session.last_alive_hosts):
        hosts = session.last_cctv_hosts or session.last_alive_hosts
        session.record_section(
            module_name="session_inventory",
            title="Ringkasan Perangkat Terdeteksi (Cache Sesi)",
            target=session.last_scan_subnet or "session",
            headers=["IP", "MAC", "Vendor", "Kategori", "Indikasi_Perangkat", "Port_Terbuka"],
            rows=[
                [
                    h.ip,
                    h.mac or "-",
                    h.vendor or "-",
                    "CCTV" if h.is_cctv else "NON-CCTV",
                    h.device_hint or "-",
                    h.open_ports_str,
                ]
                for h in hosts
            ],
            summary_lines=[f"Total Perangkat: {len(hosts)}"],
        )

    console.print(f"[cyan]Jumlah bagian laporan tercatat dalam sesi ini:[/cyan] [bold]{len(session.report_sections)}[/bold]")
    project_name = prompt_text("Nama proyek / lokasi serah terima", default="Instalasi CCTV")

    fmt_tbl = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    fmt_tbl.add_row("[cyan][1][/cyan]", "Markdown (.md) + HTML (.html) sekaligus (Rekomendasi)")
    fmt_tbl.add_row("[cyan][2][/cyan]", "Markdown (.md) saja")
    fmt_tbl.add_row("[cyan][3][/cyan]", "HTML (.html) siap cetak PDF dari browser")
    console.print(fmt_tbl)
    pick = prompt_int("Pilih format laporan gabungan", 1, 3, default=1)
    fmt = {1: "both", 2: "md", 3: "html"}[pick]

    ai_summary: Optional[str] = None
    if collect_gemini_keys() and prompt_confirm(
        "Tambahkan Ringkasan Eksekutif & Rekomendasi AI (Gemini) ke laporan BAST?",
        default=False,
    ):
        try:
            with console.status("[cyan]Menyusun Ringkasan Eksekutif via Gemini AI...[/cyan]", spinner="dots"):
                ai_summary = generate_bast_executive_summary(session, project_name)
        except GeminiError as exc:
            show_warning(
                f"Ringkasan AI dilewati ({exc}). Laporan BAST tetap dibuat tanpa ringkasan AI."
            )

    topo = get_network_topology()
    topo_lines = [
        f"Interface: {', '.join(f'{i.name} ({i.operstate}: {i.primary_cidr or "-"})' for i in topo.interfaces) or '-'}",
        f"Gateway Default: {topo.default_gateway or '-'}",
        f"VLAN / Rute Lain: {', '.join(topo.vlan_hints) if topo.vlan_hints else '-'}",
    ]

    paths = export_combined_handover_report(
        session=session,
        topology_lines=topo_lines,
        fmt=fmt,
        project_name=project_name,
        ai_summary=ai_summary,
    )
    show_success(
        "Laporan serah terima gabungan berhasil dibuat:\n"
        + "\n".join(f"• [bold]{p}[/bold]" for p in paths),
        title="Laporan Gabungan Siap",
    )


@dataclass
class BaselineDiff:
    """Hasil perbandingan kondisi perangkat sebelum vs sesudah (Baseline Diff)."""

    missing: list[dict] = field(default_factory=list)
    new: list[dict] = field(default_factory=list)
    mac_changed: list[tuple[dict, dict]] = field(default_factory=list)
    ports_changed: list[tuple[dict, dict]] = field(default_factory=list)
    unchanged_count: int = 0

    @property
    def has_changes(self) -> bool:
        """True jika ditemukan selisih perangkat/MAC/port dibanding baseline."""
        return bool(self.missing or self.new or self.mac_changed or self.ports_changed)


def resolve_baselines_dir() -> tuple[Path, Optional[tuple[int, int]]]:
    """Direktori penyimpanan snapshot baseline ~/.local/share/cctvtools/baselines."""
    home_dir, owner = resolve_real_user_home()
    return home_dir / ".local" / "share" / "cctvtools" / "baselines", owner


def _host_to_baseline_dict(host: HostRecord) -> dict:
    """Konversi HostRecord menjadi dict JSON ringkas untuk baseline."""
    return {
        "ip": host.ip,
        "mac": host.mac,
        "vendor": host.vendor,
        "is_cctv": host.is_cctv,
        "device_hint": host.device_hint,
        "ports": sorted(p.port for p in host.ports if p.state == "open"),
    }


def compute_baseline_diff(
    baseline_hosts: list[dict],
    current_hosts: list[dict],
    compare_ports: bool = True,
) -> BaselineDiff:
    """Bandingkan daftar host baseline vs kondisi scan terkini secara deterministik."""
    diff = BaselineDiff()
    base_map = {str(h["ip"]): h for h in baseline_hosts}
    curr_map = {str(h["ip"]): h for h in current_hosts}

    for ip in sorted(base_map.keys(), key=ip_sort_key):
        if ip not in curr_map:
            diff.missing.append(base_map[ip])
            continue
        old = base_map[ip]
        new = curr_map[ip]
        old_mac = str(old.get("mac", "")).upper()
        new_mac = str(new.get("mac", "")).upper()
        mac_diff = bool(old_mac and new_mac and old_mac != new_mac)

        old_ports = sorted(int(p) for p in (old.get("ports") or []))
        new_ports = sorted(int(p) for p in (new.get("ports") or []))
        port_diff = bool(compare_ports and old_ports and old_ports != new_ports)

        if mac_diff:
            diff.mac_changed.append((old, new))
        elif port_diff:
            diff.ports_changed.append((old, new))
        else:
            diff.unchanged_count += 1

    for ip in sorted(curr_map.keys(), key=ip_sort_key):
        if ip not in base_map:
            diff.new.append(curr_map[ip])

    return diff


def _scan_hosts_for_baseline(subnet: str, scan_mode: str, session: SessionState) -> list[HostRecord]:
    """Jalankan scan Quick atau Deep untuk menyimpan/membandingkan baseline."""
    if scan_mode == "deep":
        args = [
            "-sV",
            "--script",
            "http-title",
            "-p",
            "80,443,554,8000,8080,37777,34567,8899",
            "--version-intensity",
            "3",
            "-T4",
            subnet,
        ]
    else:
        topo = get_network_topology()
        is_local = any(
            str(ipaddress.IPv4Interface(c).network) == subnet
            for iface in topo.interfaces
            for c in iface.ipv4_cidrs
        )
        args = ["-sn", "-PR", subnet] if is_local else ["-sn", "-PE", "-PS80,443,554,8000,37777", subnet]

    root = run_nmap_xml(args, status_text=f"Memindai {subnet} ({scan_mode}) untuk baseline...")
    hosts = parse_nmap_hosts(root, source=f"baseline_{scan_mode}")
    session.update_hosts(hosts, subnet=subnet)
    return hosts


def run_baseline_diff(session: SessionState, cli_site: Optional[str] = None) -> int:
    """Modul 25: Baseline Snapshot & Diff (Before vs After Site Check).

    Mengembalikan 0 jika normal/selesai, 2 jika terdeteksi selisih saat mode CLI, 1 jika error.
    """
    show_module_header(
        "Modul 25: Baseline Snapshot & Diff (Before vs After)",
        "Simpan snapshot kondisi normal proyek, lalu bandingkan kapan saja untuk cek kamera hilang/baru",
    )

    base_dir, owner = resolve_baselines_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    apply_user_ownership(base_dir, owner)

    if cli_site:
        return _execute_baseline_compare(session, base_dir, cli_site)

    while True:
        saved_files = sorted(base_dir.glob("*.json"))
        console.print(f"[dim]Lokasi baseline: {base_dir} ({len(saved_files)} file tersimpan)[/dim]")
        menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        menu.add_row("[cyan][1][/cyan]", "Simpan Baseline Baru dari Subnet / Cache Sesi")
        menu.add_row("[cyan][2][/cyan]", "Bandingkan Baseline Tersimpan vs Kondisi Saat Ini")
        menu.add_row("[cyan][3][/cyan]", "Lihat / Hapus Baseline Tersimpan")
        menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
        console.print(menu)

        pick = prompt_int("Pilih aksi Modul 25", 0, 3, default=2 if saved_files else 1)
        if pick == 0:
            return 0
        if pick == 1:
            _save_baseline_flow(session, base_dir, owner)
        elif pick == 2:
            if not saved_files:
                show_warning("Belum ada file baseline tersimpan. Buat baseline baru dulu dengan opsi [1].")
                continue
            site_name = _pick_baseline_file(saved_files)
            if site_name:
                _execute_baseline_compare(session, base_dir, site_name)
        elif pick == 3:
            if not saved_files:
                show_warning("Belum ada file baseline tersimpan.")
                continue
            site_name = _pick_baseline_file(saved_files)
            if site_name and prompt_confirm(f"Hapus baseline '{site_name}'?", default=False):
                (base_dir / f"{site_name}.json").unlink(missing_ok=True)
                show_success(f"Baseline '{site_name}' dihapus.")


def _pick_baseline_file(files: list[Path]) -> Optional[str]:
    """Tampilkan tabel baseline tersimpan dan kembalikan stem nama filenya."""
    tbl = Table(title="Daftar Baseline Tersimpan", box=box.ROUNDED)
    tbl.add_column("No", style="cyan", justify="right")
    tbl.add_column("Nama Site", style="bold")
    tbl.add_column("Subnet")
    tbl.add_column("Host", justify="right")
    tbl.add_column("Waktu Simpan")

    stems: list[str] = []
    for idx, f in enumerate(files, start=1):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        stems.append(f.stem)
        tbl.add_row(
            str(idx),
            str(data.get("site") or f.stem),
            str(data.get("subnet") or "-"),
            str(len(data.get("hosts") or [])),
            str(data.get("saved_at") or "-"),
        )
    console.print(tbl)
    choice = prompt_int("Pilih nomor baseline (0 batal)", 0, len(files), default=1)
    return None if choice == 0 else stems[choice - 1]


def _save_baseline_flow(
    session: SessionState,
    base_dir: Path,
    owner: Optional[tuple[int, int]],
) -> None:
    """Simpan snapshot baseline baru ke file JSON."""
    site_raw = prompt_text("Nama site / lokasi baseline (mis. gudang_a)", default="site_cctv")
    site_slug = sanitize_filename_token(site_raw)

    hosts: list[HostRecord] = []
    subnet = session.last_scan_subnet or ""
    scan_mode = "quick"

    if session.last_alive_hosts and prompt_confirm(
        f"Gunakan hasil scan sesi terakhir ({len(session.last_alive_hosts)} host di {subnet or 'sesi'})?",
        default=True,
    ):
        hosts = list(session.last_alive_hosts)
        if any(h.ports for h in hosts):
            scan_mode = "deep"
    else:
        if not require_binaries("nmap"):
            return
        subnet, _, _ = select_subnet_target(session)
        console.print("Mode scan baseline: [cyan][1][/cyan] Deep CCTV Scan (dengan port)  [cyan][2][/cyan] Quick Scan (cepat)")
        m_pick = prompt_int("Pilih mode", 1, 2, default=1)
        scan_mode = "deep" if m_pick == 1 else "quick"
        try:
            hosts = _scan_hosts_for_baseline(subnet, scan_mode, session)
        except NmapExecutionError as exc:
            show_error(str(exc))
            return

    payload = {
        "site": site_raw,
        "subnet": subnet,
        "scan_mode": scan_mode,
        "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hosts": [_host_to_baseline_dict(h) for h in hosts],
    }
    out_file = base_dir / f"{site_slug}.json"
    out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    apply_user_ownership(out_file, owner)
    show_success(f"Baseline '{site_slug}' ({len(hosts)} perangkat) disimpan ke {out_file}")


def _execute_baseline_compare(session: SessionState, base_dir: Path, site_name: str) -> int:
    """Muat baseline, jalankan scan ulang pada subnet-nya, dan tampilkan laporan selisih."""
    slug = sanitize_filename_token(site_name)
    file_path = base_dir / f"{slug}.json"
    if not file_path.is_file():
        show_error(f"Baseline '{slug}' tidak ditemukan di {base_dir}")
        return 1

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        show_error(f"Gagal membaca baseline: {exc}")
        return 1

    subnet = str(data.get("subnet") or "")
    scan_mode = str(data.get("scan_mode") or "quick")
    base_hosts = list(data.get("hosts") or [])
    if not subnet:
        show_error("File baseline tidak memiliki informasi subnet.")
        return 1
    if not require_binaries("nmap"):
        return 1

    try:
        curr_records = _scan_hosts_for_baseline(subnet, scan_mode, session)
    except NmapExecutionError as exc:
        show_error(str(exc))
        return 1

    curr_dicts = [_host_to_baseline_dict(h) for h in curr_records]
    diff = compute_baseline_diff(base_hosts, curr_dicts, compare_ports=(scan_mode == "deep"))

    export_rows: list[list[str]] = []
    if not diff.has_changes:
        show_success(
            f"KONDISI SAMA DENGAN BASELINE '{slug}' ({diff.unchanged_count} perangkat cocok, 0 perubahan).",
            title="Baseline Cocok",
        )
    else:
        show_warning(
            f"Terdeteksi perubahan terhadap baseline '{slug}': "
            f"Hilang={len(diff.missing)}, Baru={len(diff.new)}, "
            f"MAC Berubah={len(diff.mac_changed)}, Port Berubah={len(diff.ports_changed)}",
            title="Perubahan Topologi Terdeteksi",
        )
        tbl = Table(title=f"Diff Baseline '{slug}' ({subnet})", box=box.ROUNDED)
        tbl.add_column("Status", justify="center")
        tbl.add_column("IP", style="bold cyan")
        tbl.add_column("Info Baseline")
        tbl.add_column("Info Sekarang")

        for h in diff.missing:
            info_old = f"{h.get('mac') or '-'} ({h.get('vendor') or '-'})"
            tbl.add_row(status_badge("risk", "HILANG/OFFLINE"), str(h["ip"]), info_old, "-")
            export_rows.append(["HILANG", str(h["ip"]), info_old, "-"])
        for h in diff.new:
            info_new = f"{h.get('mac') or '-'} ({h.get('vendor') or '-'})"
            tbl.add_row(status_badge("warn", "BARU/ASING"), str(h["ip"]), "-", info_new)
            export_rows.append(["BARU", str(h["ip"]), "-", info_new])
        for old, new in diff.mac_changed:
            tbl.add_row(
                status_badge("risk", "MAC BERUBAH"),
                str(old["ip"]),
                str(old.get("mac") or "-"),
                str(new.get("mac") or "-"),
            )
            export_rows.append(["MAC_BERUBAH", str(old["ip"]), str(old.get("mac") or "-"), str(new.get("mac") or "-")])
        for old, new in diff.ports_changed:
            op = ",".join(str(p) for p in (old.get("ports") or []))
            np = ",".join(str(p) for p in (new.get("ports") or []))
            tbl.add_row(status_badge("warn", "PORT BERUBAH"), str(old["ip"]), op, np)
            export_rows.append(["PORT_BERUBAH", str(old["ip"]), op, np])

        console.print(tbl)

    export_report(
        module_name="baseline_diff",
        target=slug,
        headers=["Status", "IP", "Baseline", "Sekarang"],
        rows=export_rows or [["COCOK", subnet, f"{diff.unchanged_count} host", f"{len(curr_dicts)} host"]],
        summary_lines=[
            f"Baseline: {slug} ({data.get('saved_at', '-')})",
            f"Subnet: {subnet} | Hilang={len(diff.missing)} | Baru={len(diff.new)} | MAC Berubah={len(diff.mac_changed)} | Port Berubah={len(diff.ports_changed)}",
        ],
        title=f"Baseline Diff ({slug})",
        session=session,
    )
    return 2 if diff.has_changes else 0


def build_ip_allocation_plan(
    subnet_cidr: str,
    used_ips: set[str],
    nvr_count: int = 1,
    camera_count: int = 8,
    start_ip: Optional[str] = None,
    gateway_ip: Optional[str] = None,
    avoid_ips: Optional[set[str]] = None,
) -> tuple[list[dict[str, str]], Optional[str]]:
    """Susun rencana alokasi IP berurutan yang aman dari IP terpakai & pool DHCP."""
    net = ipaddress.IPv4Network(subnet_cidr, strict=False)
    blocked = set(used_ips) | set(avoid_ips or set())
    if gateway_ip:
        blocked.add(gateway_ip)

    start_int = int(ipaddress.IPv4Address(start_ip)) if start_ip else int(net.network_address) + 1
    free_hosts = [
        str(h) for h in net.hosts()
        if int(h) >= start_int and str(h) not in blocked
    ]

    labels = [f"NVR-{i:02d}" for i in range(1, nvr_count + 1)] + [
        f"CAM-{i:02d}" for i in range(1, camera_count + 1)
    ]
    netmask = str(net.netmask)
    gw_str = gateway_ip or "-"

    allocations: list[dict[str, str]] = []
    for label, ip_str in zip(labels, free_hosts):
        role = "NVR / Recorder" if label.startswith("NVR-") else "IP Camera"
        allocations.append(
            {
                "device": label,
                "role": role,
                "ip": ip_str,
                "netmask": netmask,
                "prefix": f"/{net.prefixlen}",
                "gateway": gw_str,
            }
        )

    warning = None
    if len(allocations) < len(labels):
        warning = (
            f"Hanya tersedia {len(allocations)} IP kosong dari kebutuhan {len(labels)} perangkat "
            f"mulai {start_ip or str(net.network_address + 1)}."
        )
    return allocations, warning


def run_ip_plan_builder(session: SessionState) -> None:
    """Modul 26: Perencana Alokasi IP Otomatis untuk tim instalasi."""
    show_module_header(
        "Modul 26: Perencana Alokasi IP Otomatis (IP Plan Builder)",
        "Memetakan daftar IP NVR & kamera dari IP kosong aman untuk panduan pemasangan lapangan",
    )

    target_subnet, _, _ = select_subnet_target(session)
    net = ipaddress.IPv4Network(target_subnet, strict=False)

    used_ips: set[str] = {
        h.ip for h in session.last_alive_hosts if ipaddress.IPv4Address(h.ip) in net
    }
    if used_ips:
        console.print(
            f"[green]Info:[/green] Menggunakan {len(used_ips)} IP terpakai dari hasil scan sesi di {target_subnet}."
        )
    else:
        console.print(
            "[yellow]Belum ada hasil scan sesi untuk subnet ini.[/yellow] Anda bisa scan cepat dulu atau input pengecualian."
        )
        if require_binaries("nmap") and prompt_confirm(
            f"Jalankan Quick Scan pada {target_subnet} dulu agar IP terpakai otomatis dihindari?",
            default=True,
        ):
            try:
                hosts = _scan_hosts_for_baseline(target_subnet, "quick", session)
                used_ips = {h.ip for h in hosts}
            except NmapExecutionError as exc:
                show_warning(f"Scan gagal ({exc}), lanjut dengan input manual.")

    avoid_raw = prompt_text(
        "Rentang/IP tambahan yang ingin dihindari (mis. DHCP/Server, pisah koma/CIDR, kosongkan jika tidak ada)",
        default="",
    )
    avoid_ips: set[str] = set()
    if avoid_raw:
        try:
            avoid_ips = set(expand_ip_tokens(avoid_raw))
        except ValueError as exc:
            show_warning(f"Input pengecualian diabaikan ({exc}).")

    topo = get_network_topology()
    hosts = list(net.hosts())
    fallback_host = str(hosts[0]) if hosts else str(net.network_address)
    default_gw = topo.default_gateway or fallback_host
    gw_input = prompt_text("IP Gateway untuk dicantumkan pada rencana", default=default_gw)
    default_start = str(hosts[min(9, len(hosts) - 1)]) if hosts else str(net.network_address)
    start_ip = prompt_text("Mulai alokasi dari IP", default=default_start)
    try:
        if ipaddress.IPv4Address(start_ip) not in net:
            start_ip = None
    except ValueError:
        start_ip = None

    nvr_count = prompt_int("Jumlah NVR", 0, 32, default=1)
    cam_count = prompt_int("Jumlah Kamera CCTV", 1, 512, default=8)

    allocations, warn = build_ip_allocation_plan(
        subnet_cidr=target_subnet,
        used_ips=used_ips,
        nvr_count=nvr_count,
        camera_count=cam_count,
        start_ip=start_ip,
        gateway_ip=gw_input or None,
        avoid_ips=avoid_ips,
    )

    if warn:
        show_warning(warn)

    table = Table(title=f"Rencana Alokasi IP ({target_subnet})", box=box.ROUNDED)
    table.add_column("Label Perangkat", style="bold cyan")
    table.add_column("Tipe")
    table.add_column("IP Rencana", style="bold green")
    table.add_column("Subnet Mask")
    table.add_column("Gateway")

    export_rows: list[list[str]] = []
    for row in allocations:
        table.add_row(row["device"], row["role"], row["ip"], row["netmask"], row["gateway"])
        export_rows.append([row["device"], row["role"], row["ip"], row["netmask"], row["gateway"]])

    console.print()
    console.print(table)

    export_report(
        module_name="ip_plan",
        target=target_subnet,
        headers=["Label_Perangkat", "Tipe", "IP_Rencana", "Subnet_Mask", "Gateway"],
        rows=export_rows,
        summary_lines=[
            f"Subnet: {target_subnet}",
            f"Total Rencana: {len(allocations)} perangkat ({nvr_count} NVR, {cam_count} Kamera)",
            f"IP Terpakai Dihindari: {len(used_ips | avoid_ips)}",
        ],
        title="Rencana Alokasi IP CCTV",
        session=session,
    )
