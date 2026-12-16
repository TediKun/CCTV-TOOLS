"""Modul 20 & 21: Kalkulator Storage/Bandwidth NVR dan Export Laporan Gabungan Serah Terima."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from rich import box
from rich.table import Table

from cctvtools.modules.ai_advisor import generate_bast_executive_summary
from cctvtools.utils.exporter import export_combined_handover_report, export_report
from cctvtools.utils.gemini_client import GeminiError, collect_gemini_keys
from cctvtools.utils.network import get_network_topology
from cctvtools.utils.session import SessionState
from cctvtools.utils.ui import (
    console,
    prompt_confirm,
    prompt_int,
    prompt_text,
    show_module_header,
    show_success,
    show_warning,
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
