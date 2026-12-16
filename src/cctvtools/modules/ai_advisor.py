"""Modul 22: AI Field Advisor (Gemini) & Manajemen Multi API Key."""

from __future__ import annotations

import getpass

from rich import box
from rich.panel import Panel
from rich.table import Table

from cctvtools.utils.exporter import export_report
from cctvtools.utils.gemini_client import (
    AVAILABLE_GEMINI_MODELS,
    DEFAULT_GEMINI_MODEL,
    GeminiError,
    collect_gemini_keys,
    generate_gemini_text,
    get_gemini_config_path,
    load_gemini_config,
    mask_api_key,
    save_gemini_config,
    test_single_gemini_key,
)
from cctvtools.utils.network import get_network_topology
from cctvtools.utils.session import SessionState
from cctvtools.utils.ui import (
    console,
    prompt_confirm,
    prompt_int,
    prompt_text,
    show_error,
    show_module_header,
    show_success,
    show_warning,
)

ADVISOR_SYSTEM_PROMPT = (
    "Anda adalah Senior Network & CCTV Field Engineer berpengalaman di lingkungan Linux/Arch Linux. "
    "Jawab selalu dalam Bahasa Indonesia yang ringkas, teknis, akurat, dan terstruktur dalam poin aksi lapangan. "
    "Jangan pernah mengarang data yang tidak ada pada konteks; jika data kurang, sebutkan pemeriksaan apa yang perlu dijalankan di cctvtools."
)


def build_session_context_for_ai(session: SessionState, max_rows_per_section: int = 12) -> str:
    """Rangkum kondisi topologi, host CCTV, dan hasil audit sesi tanpa kredensial sensitif."""
    topo = get_network_topology()
    lines: list[str] = ["[TOPOLOGI LAPTOP]"]
    if topo.interfaces:
        for iface in topo.interfaces:
            ips = ", ".join(iface.ipv4_cidrs) if iface.ipv4_cidrs else "tanpa IP"
            lines.append(f"- {iface.name} ({iface.media_label}, {iface.operstate}): {ips}")
    else:
        lines.append("- Tidak ada interface aktif")
    lines.append(f"- Gateway Default: {topo.default_gateway or '-'}")
    if topo.vlan_hints:
        lines.append(f"- Indikasi VLAN/Rute: {'; '.join(topo.vlan_hints[:5])}")

    if session.last_cctv_hosts:
        lines.append(f"\n[PERANGKAT CCTV TERDETEKSI ({len(session.last_cctv_hosts)})]")
        for h in session.last_cctv_hosts[:15]:
            lines.append(
                f"- {h.ip} | Vendor: {h.vendor or '-'} | Hint: {h.device_hint or '-'} | Port: {h.open_ports_str}"
            )
    elif session.last_alive_hosts:
        lines.append(f"\n[HOST AKTIF ({len(session.last_alive_hosts)})]")
        for h in session.last_alive_hosts[:15]:
            lines.append(f"- {h.ip} | Vendor: {h.vendor or '-'} | Port: {h.open_ports_str}")

    if session.last_measured_bitrates_kbps:
        avg_kbps = round(
            sum(session.last_measured_bitrates_kbps) / len(session.last_measured_bitrates_kbps),
            1,
        )
        lines.append(f"\n[BITRATE FFPROBE TERUKUR]: rata-rata {avg_kbps} kbps")

    if session.report_sections:
        lines.append(f"\n[RINGKASAN MODUL YANG TELAH DIJALANKAN ({len(session.report_sections)})]")
        for sec in session.report_sections[-8:]:
            lines.append(f"## {sec.title} (target: {sec.target})")
            for sline in sec.summary_lines:
                lines.append(f"  * {sline}")
            if sec.headers and sec.rows:
                lines.append("  * Sampel data: " + " | ".join(sec.headers))
                for r in sec.rows[:max_rows_per_section]:
                    lines.append("    - " + " | ".join(r))
                if len(sec.rows) > max_rows_per_section:
                    lines.append(f"    - ... (+{len(sec.rows) - max_rows_per_section} baris lainnya)")

    return "\n".join(lines)


def generate_bast_executive_summary(session: SessionState, project_name: str) -> str:
    """Minta Gemini menyusun ringkasan eksekutif & prioritas perbaikan untuk laporan BAST."""
    ctx = build_session_context_for_ai(session)
    prompt = (
        f"Susun Ringkasan Eksekutif & Rekomendasi Tindak Lanjut untuk Berita Acara / Serah Terima proyek '{project_name}'.\n"
        "Gunakan format ringkas berisi:\n"
        "1. Gambaran Kondisi Jaringan & CCTV Saat Ini\n"
        "2. Temuan Kritis / Perlu Perbaikan (urutkan prioritas Tinggi, Sedang, Rendah)\n"
        "3. Rekomendasi Hardening & Maintenance\n\n"
        f"Data teknis sesi:\n{ctx}"
    )
    text, _, _ = generate_gemini_text(
        prompt=prompt,
        session=session,
        system_instruction=ADVISOR_SYSTEM_PROMPT,
        timeout=35.0,
    )
    return text


def run_module(session: SessionState) -> None:
    """Entry point Modul 22: AI Field Advisor & Manajemen Gemini API Key."""
    show_module_header(
        "Modul 22: AI Field Advisor (Gemini)",
        "Analisis otomatis hasil scan/audit, tanya gejala lapangan, & kelola multi API key Gemini",
    )

    while True:
        _show_ai_status_bar()
        menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        menu.add_row("[cyan][1][/cyan]", "Analisis Otomatis Hasil Sesi Ini (Root-Cause & Checklist)")
        menu.add_row("[cyan][2][/cyan]", "Tanya / Konsultasi Gejala Lapangan ke Gemini")
        menu.add_row("[cyan][3][/cyan]", "Identifikasi Banner / Firmware Perangkat")
        menu.add_row("[cyan][4][/cyan]", "Kelola Gemini API Key & Model (Add/Hapus/Uji/Info .env)")
        menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
        console.print(menu)

        choice = prompt_int("Pilih aksi Modul 22", 0, 4, default=1)
        if choice == 0:
            return
        if choice == 1:
            _run_auto_session_analysis(session)
        elif choice == 2:
            _run_symptom_chat(session)
        elif choice == 3:
            _run_banner_identifier(session)
        elif choice == 4:
            _run_key_manager(session)


def _show_ai_status_bar() -> None:
    """Tampilkan status jumlah key aktif dan model Gemini yang dipakai."""
    cfg = load_gemini_config()
    keys = collect_gemini_keys()
    cfg_path, _ = get_gemini_config_path()
    key_status = (
        f"[green]{len(keys)} key aktif[/green]"
        if keys
        else "[yellow]0 key (tambahkan via opsi [4] atau .env)[/yellow]"
    )
    console.print(
        f"[bold]Status Gemini:[/bold] {key_status}  |  "
        f"[bold]Model:[/bold] [cyan]{cfg.model}[/cyan]  |  "
        f"[dim]Config: {cfg_path}[/dim]\n"
    )


def _ask_gemini_and_display(
    prompt: str,
    session: SessionState,
    title: str,
    export_slug: str,
) -> None:
    """Jalankan query ke Gemini dengan spinner, tampilkan Panel, dan tawarkan export."""
    try:
        with console.status("[cyan]Menghubungi Gemini API (auto-failover multi-key aktif)...[/cyan]", spinner="dots"):
            answer, used_key, model_name = generate_gemini_text(
                prompt=prompt,
                session=session,
                system_instruction=ADVISOR_SYSTEM_PROMPT,
            )
    except GeminiError as exc:
        show_error(str(exc), title="Gemini AI Tidak Tersedia")
        return

    console.print()
    console.print(
        Panel(
            answer,
            title=f"[bold cyan]{title}[/bold cyan] [dim]({model_name} | key {used_key})[/dim]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    export_report(
        module_name=export_slug,
        target=model_name,
        headers=["Bagian", "Isi"],
        rows=[["Prompt_Ringkas", prompt.splitlines()[0][:200]], ["Jawaban_AI", answer]],
        summary_lines=[f"Model: {model_name}", f"Key: {used_key}"],
        title=title,
        session=session,
    )


def _run_auto_session_analysis(session: SessionState) -> None:
    """Analisis seluruh temuan sesi dengan Gemini."""
    if not session.report_sections and not session.last_alive_hosts and not session.last_cctv_hosts:
        show_warning(
            "Belum ada data scan/audit pada sesi ini.\n"
            "Jalankan minimal satu modul (misal Modul 2, 3, 5, 10, atau 12) atau gunakan opsi [2] Tanya Gejala."
        )
        return

    ctx = build_session_context_for_ai(session)
    prompt = (
        "Analisis seluruh hasil pemeriksaan lapangan cctvtools di bawah ini.\n"
        "Berikan:\n"
        "1. Diagnosis masalah utama (jaringan, fisik kabel, RTSP/ONVIF, jam/NTP, atau keamanan)\n"
        "2. Urutan langkah perbaikan praktis di lapangan\n"
        "3. Modul cctvtools (nomor 1-30) apa yang sebaiknya dijalankan berikutnya untuk konfirmasi\n\n"
        f"{ctx}"
    )
    _ask_gemini_and_display(
        prompt=prompt,
        session=session,
        title="Analisis Otomatis Sesi Lapangan",
        export_slug="ai_session_analysis",
    )


def _run_symptom_chat(session: SessionState) -> None:
    """Tanya gejala atau error CCTV di lapangan dengan konteks sesi opsional."""
    include_ctx = bool(session.report_sections or session.last_cctv_hosts or session.last_alive_hosts)
    use_ctx = False
    if include_ctx:
        use_ctx = prompt_confirm("Sertakan ringkasan hasil scan sesi ini sebagai konteks?", default=True)

    ctx_block = f"\n\nKonteks jaringan saat ini:\n{build_session_context_for_ai(session)}" if use_ctx else ""

    console.print("[dim]Ketik keluhan/pertanyaan lapangan (kosongkan atau Ctrl+C untuk selesai).[/dim]")
    while True:
        question = prompt_text("Pertanyaan Anda", default="")
        if not question:
            return
        prompt = f"Pertanyaan teknisi CCTV di lapangan:\n{question}{ctx_block}"
        _ask_gemini_and_display(
            prompt=prompt,
            session=session,
            title="Saran AI Field Advisor",
            export_slug="ai_field_advisor",
        )
        if not prompt_confirm("Ajukan pertanyaan lain?", default=False):
            return


def _run_banner_identifier(session: SessionState) -> None:
    """Analisis banner HTTP/RTSP/product/version untuk identifikasi perangkat & catatan firmware."""
    hosts_with_info = [
        h for h in (session.last_cctv_hosts or session.last_alive_hosts)
        if h.device_hint or h.ports or h.vendor
    ]
    raw_input_block = ""

    if hosts_with_info and prompt_confirm(
        f"Analisis banner dari hasil scan terakhir ({len(hosts_with_info)} perangkat)?",
        default=True,
    ):
        lines = []
        for h in hosts_with_info[:20]:
            ports_detail = ", ".join(
                f"{p.port}/{p.protocol}({p.service} {p.product} {p.version})".strip()
                for p in h.ports
                if p.state == "open"
            )
            lines.append(f"- {h.ip} | MAC={h.mac or '-'} | Vendor={h.vendor or '-'} | Hint={h.device_hint or '-'} | {ports_detail}")
        raw_input_block = "\n".join(lines)
    else:
        raw_input_block = prompt_text("Tempel teks banner / http-title / model kamera")
        if not raw_input_block:
            return

    prompt = (
        "Identifikasi perangkat CCTV/jaringan dari daftar banner, OUI vendor, dan port di bawah ini.\n"
        "Untuk tiap perangkat penting jelaskan: kemungkinan merk/seri, fungsi layanan/port, "
        "apakah firmware/protokol tampak lawas atau berisiko, dan saran hardening.\n\n"
        f"{raw_input_block}"
    )
    _ask_gemini_and_display(
        prompt=prompt,
        session=session,
        title="Identifikasi Banner & Firmware (Gemini)",
        export_slug="ai_banner_identify",
    )


def _run_key_manager(session: SessionState) -> None:
    """Menu interaktif mengelola banyak Gemini API Key, model, dan melihat info .env."""
    cfg_path, _ = get_gemini_config_path()

    while True:
        cfg = load_gemini_config()
        all_keys = collect_gemini_keys()

        console.print()
        k_table = Table(title="Daftar Gemini API Key Aktif", box=box.ROUNDED)
        k_table.add_column("No", style="cyan", justify="right")
        k_table.add_column("Key (Masked)", style="bold")
        k_table.add_column("Sumber")
        for idx, (k, src) in enumerate(all_keys, start=1):
            k_table.add_row(str(idx), mask_api_key(k), src)
        if not all_keys:
            k_table.add_row("-", "[dim](Belum ada key)[/dim]", "-")
        console.print(k_table)
        console.print(
            f"[dim]Model aktif: [cyan]{cfg.model}[/cyan] | "
            f"Opsi .env: taruh GEMINI_API_KEY atau GEMINI_API_KEYS=key1,key2 di ./.env atau ~/.config/cctvtools/.env[/dim]\n"
        )

        act_tbl = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        act_tbl.add_row("[cyan][1][/cyan]", "Tambah Gemini API Key (bisa banyak dipisah koma)")
        act_tbl.add_row("[cyan][2][/cyan]", "Uji Semua API Key Aktif")
        act_tbl.add_row("[cyan][3][/cyan]", "Hapus API Key dari Config CLI")
        act_tbl.add_row("[cyan][4][/cyan]", f"Ganti Model Gemini (saat ini: {cfg.model})")
        act_tbl.add_row("[cyan][0][/cyan]", "Kembali")
        console.print(act_tbl)

        act = prompt_int("Pilih aksi key manager", 0, 4, default=0)
        if act == 0:
            return
        if act == 1:
            raw = getpass.getpass("Masukkan 1 atau beberapa Gemini API Key (pisah koma, input disembunyikan): ").strip()
            if not raw:
                console.print("[yellow]Tidak ada key yang dimasukkan.[/yellow]")
                continue
            new_keys = [t.strip() for t in raw.split(",") if t.strip()]
            added = 0
            for nk in new_keys:
                if nk not in cfg.keys:
                    cfg.keys.append(nk)
                    added += 1
            save_gemini_config(cfg)
            session.gemini_key_index = 0
            show_success(f"{added} API key baru disimpan aman (chmod 600) ke {cfg_path}.")
            if new_keys and prompt_confirm("Uji koneksi key yang baru ditambahkan sekarang?", default=True):
                for nk in new_keys:
                    ok, msg = test_single_gemini_key(nk, model=cfg.model)
                    color = "green" if ok else "red"
                    console.print(f"  • {mask_api_key(nk)} -> [{color}]{msg}[/{color}]")

        elif act == 2:
            if not all_keys:
                show_warning("Belum ada API key untuk diuji.")
                continue
            with console.status("[cyan]Menguji semua Gemini API key...[/cyan]"):
                results = [(mask_api_key(k), src, *test_single_gemini_key(k, model=cfg.model)) for k, src in all_keys]
            for masked, src, ok, msg in results:
                color = "green" if ok else "red"
                console.print(f"  • {masked} ({src}) -> [{color}]{msg}[/{color}]")

        elif act == 3:
            if not cfg.keys:
                show_warning("Tidak ada key tersimpan di Config CLI (key dari .env perlu dihapus di file .env).")
                continue
            for idx, k in enumerate(cfg.keys, start=1):
                console.print(f"  [cyan][{idx}][/cyan] {mask_api_key(k)}")
            del_idx = prompt_int("Pilih nomor key yang ingin dihapus (0 batal)", 0, len(cfg.keys), default=0)
            if del_idx > 0:
                removed = cfg.keys.pop(del_idx - 1)
                save_gemini_config(cfg)
                session.gemini_key_index = 0
                show_success(f"Key {mask_api_key(removed)} dihapus dari {cfg_path}.")

        elif act == 4:
            m_tbl = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
            for idx, m in enumerate(AVAILABLE_GEMINI_MODELS, start=1):
                m_tbl.add_row(f"[cyan][{idx}][/cyan]", m)
            custom_idx = len(AVAILABLE_GEMINI_MODELS) + 1
            m_tbl.add_row(f"[cyan][{custom_idx}][/cyan]", "Masukkan nama model custom")
            console.print(m_tbl)
            mpick = prompt_int("Pilih model", 1, custom_idx, default=1)
            if mpick <= len(AVAILABLE_GEMINI_MODELS):
                cfg.model = AVAILABLE_GEMINI_MODELS[mpick - 1]
            else:
                cfg.model = prompt_text("Nama model Gemini", default=DEFAULT_GEMINI_MODEL)
            save_gemini_config(cfg)
            show_success(f"Model aktif diubah ke [bold]{cfg.model}[/bold].")
