"""Utilitas export laporan hasil scan/audit ke CSV atau TXT di direktori user."""

from __future__ import annotations

import csv
import html
import re
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Optional

from cctvtools.utils.session import apply_user_ownership, resolve_real_user_home
from cctvtools.utils.ui import console, prompt_confirm, prompt_int

if TYPE_CHECKING:
    from cctvtools.utils.session import SessionState


def resolve_user_reports_dir() -> tuple[Path, Optional[tuple[int, int]]]:
    """Tentukan folder ~/cctvtools_reports milik user asli (meski dijalankan via sudo).

    Mengembalikan (path_folder_reports, (uid, gid) untuk chown atau None).
    """
    home_dir, owner = resolve_real_user_home()
    return home_dir / "cctvtools_reports", owner


def sanitize_filename_token(token: str) -> str:
    """Bersihkan string nama modul/target agar aman menjadi bagian nama file."""
    cleaned = token.strip().replace("/", "_").replace("\\", "_").replace(":", "-")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", cleaned)
    cleaned = cleaned.strip("._-")
    return cleaned or "target"


def _apply_owner(path: Path, owner: Optional[tuple[int, int]]) -> None:
    """Ubah kepemilikan file/direktori ke user asli jika dijalankan via sudo."""
    apply_user_ownership(path, owner)


def export_report(
    module_name: str,
    target: str,
    headers: list[str],
    rows: Iterable[list[object]],
    summary_lines: Optional[list[str]] = None,
    title: Optional[str] = None,
    session: Optional[SessionState] = None,
) -> Optional[Path]:
    """Tampilkan prompt y/n untuk menyimpan laporan ke ~/cctvtools_reports/ dalam CSV/TXT."""
    row_list = [["" if cell is None else str(cell) for cell in row] for row in rows]

    if session is not None:
        session.record_section(
            module_name=module_name,
            title=title or f"Laporan {module_name}",
            target=target,
            headers=headers,
            rows=row_list,
            summary_lines=summary_lines,
        )

    if session is not None and session.non_interactive:
        if session.auto_export_fmt not in ("csv", "txt"):
            return None
        ext = session.auto_export_fmt
    else:
        console.print()
        if not prompt_confirm("Simpan hasil ke file?", default=False):
            return None

        console.print("Format laporan: [cyan][1][/cyan] CSV (default)  [cyan][2][/cyan] TXT")
        fmt_choice = prompt_int("Pilih format", 1, 2, default=1)
        ext = "csv" if fmt_choice == 1 else "txt"

    reports_dir, owner = resolve_user_reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)
    _apply_owner(reports_dir, owner)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    mod_slug = sanitize_filename_token(module_name)
    target_slug = sanitize_filename_token(target)
    filename = f"cctvtools_{mod_slug}_{target_slug}_{timestamp}.{ext}"
    output_path = reports_dir / filename

    if ext == "csv":
        _write_csv(output_path, headers, row_list)
    else:
        _write_txt(
            output_path,
            title or f"Laporan {module_name}",
            target,
            timestamp,
            headers,
            row_list,
            summary_lines or [],
        )

    _apply_owner(output_path, owner)
    console.print(f"[green]Laporan berhasil disimpan ke:[/green] [bold]{output_path}[/bold]")
    return output_path


def _write_csv(path: Path, headers: list[str], rows: list[list[str]]) -> None:
    """Tulis tabel hasil ke berkas CSV UTF-8."""
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(rows)


def _write_txt(
    path: Path,
    title: str,
    target: str,
    timestamp: str,
    headers: list[str],
    rows: list[list[str]],
    summary_lines: list[str],
) -> None:
    """Tulis laporan teks rapi dengan tabel rata kolom."""
    lines = [
        "=" * 78,
        f"CCTV TOOLS - {title}",
        f"Target    : {target}",
        f"Waktu     : {timestamp}",
        "=" * 78,
        "",
    ]

    if summary_lines:
        lines.append("[RINGKASAN]")
        lines.extend(summary_lines)
        lines.append("")

    if headers:
        widths = [len(h) for h in headers]
        for row in rows:
            for idx, cell in enumerate(row):
                if idx < len(widths):
                    widths[idx] = max(widths[idx], len(cell))

        def fmt_row(cols: list[str]) -> str:
            padded = [
                (cols[i] if i < len(cols) else "").ljust(widths[i])
                for i in range(len(headers))
            ]
            return " | ".join(padded)

        header_line = fmt_row(headers)
        lines.append(header_line)
        lines.append("-+-".join("-" * w for w in widths))
        if rows:
            for row in rows:
                lines.append(fmt_row(row))
        else:
            lines.append("(Tidak ada data)")

    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def prepare_user_output_path(filename: str) -> tuple[Path, Optional[tuple[int, int]]]:
    """Siapkan path di ~/cctvtools_reports/ dengan kepemilikan folder milik user asli."""
    reports_dir, owner = resolve_user_reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)
    _apply_owner(reports_dir, owner)
    return reports_dir / filename, owner


def finalize_user_file_owner(path: Path, owner: Optional[tuple[int, int]]) -> None:
    """Sesuaikan kepemilikan file hasil ekspor ke user asli."""
    _apply_owner(path, owner)


def export_combined_handover_report(
    session: SessionState,
    topology_lines: list[str],
    fmt: str = "both",
    project_name: str = "Instalasi CCTV",
    ai_summary: Optional[str] = None,
) -> list[Path]:
    """Bangun laporan serah terima gabungan (Markdown &/atau HTML) dari seluruh sesi."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    slug = sanitize_filename_token(project_name)
    created: list[Path] = []

    if fmt in ("md", "both"):
        md_path, owner = prepare_user_output_path(f"cctvtools_BAST_{slug}_{timestamp}.md")
        md_lines = [
            f"# Laporan Serah Terima & Audit Jaringan CCTV — {project_name}",
            f"- **Tanggal Generate:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Total Modul Tercatat:** {len(session.report_sections)}",
            "",
        ]
        if ai_summary:
            md_lines.extend(
                [
                    "## Ringkasan Eksekutif & Rekomendasi (AI Gemini)",
                    ai_summary.strip(),
                    "",
                ]
            )
        md_lines.extend(
            [
                "## Topologi Perangkat Lapangan",
                *[f"- {ln}" for ln in topology_lines],
                "",
            ]
        )
        for idx, sec in enumerate(session.report_sections, start=1):
            md_lines.append(f"## {idx}. {sec.title}")
            md_lines.append(f"- **Target:** `{sec.target}`  |  **Waktu:** {sec.timestamp}")
            for sl in sec.summary_lines:
                md_lines.append(f"- {sl}")
            md_lines.append("")
            if sec.headers:
                md_lines.append("| " + " | ".join(sec.headers) + " |")
                md_lines.append("| " + " | ".join("---" for _ in sec.headers) + " |")
                if sec.rows:
                    for row in sec.rows:
                        safe_cells = [c.replace("|", "\\|").replace("\n", " ") for c in row]
                        md_lines.append("| " + " | ".join(safe_cells) + " |")
                else:
                    md_lines.append("| " + " | ".join("-" for _ in sec.headers) + " |")
                md_lines.append("")
        md_path.write_text("\n".join(md_lines), encoding="utf-8")
        finalize_user_file_owner(md_path, owner)
        created.append(md_path)

    if fmt in ("html", "both"):
        html_path, owner = prepare_user_output_path(f"cctvtools_BAST_{slug}_{timestamp}.html")
        sections_html: list[str] = []
        for idx, sec in enumerate(session.report_sections, start=1):
            sum_li = "".join(f"<li>{html.escape(s)}</li>" for s in sec.summary_lines)
            if sec.headers:
                ths = "".join(f"<th>{html.escape(h)}</th>" for h in sec.headers)
                if sec.rows:
                    trs = "".join(
                        "<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in row) + "</tr>"
                        for row in sec.rows
                    )
                else:
                    trs = f"<tr><td colspan='{len(sec.headers)}'><em>Tidak ada data</em></td></tr>"
                tbl_html = f"<table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>"
            else:
                tbl_html = ""
            sections_html.append(
                f"<section><h2>{idx}. {html.escape(sec.title)}</h2>"
                f"<p class='meta'>Target: <code>{html.escape(sec.target)}</code> | Waktu: {html.escape(sec.timestamp)}</p>"
                f"<ul>{sum_li}</ul>{tbl_html}</section>"
            )

        topo_li = "".join(f"<li>{html.escape(t)}</li>" for t in topology_lines)
        ai_html = ""
        if ai_summary:
            ai_escaped = "<br>".join(html.escape(ln) for ln in ai_summary.strip().splitlines())
            ai_html = (
                "<section style='border-left:4px solid #0284c7;background:#f0f9ff'>"
                "<h2>Ringkasan Eksekutif &amp; Rekomendasi (AI Gemini)</h2>"
                f"<div style='line-height:1.55'>{ai_escaped}</div></section>"
            )
        doc = (
            "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
            f"<title>Laporan CCTV - {html.escape(project_name)}</title>"
            "<style>"
            "body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1e293b;background:#f8fafc}"
            "h1{color:#0f172a;border-bottom:2px solid #0284c7;padding-bottom:.5rem}"
            "section{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}"
            "h2{margin-top:0;color:#0369a1;font-size:1.15rem}"
            ".meta{color:#475569;font-size:.9rem}"
            "table{width:100%;border-collapse:collapse;margin-top:.75rem;font-size:.9rem}"
            "th,td{border:1px solid #cbd5e1;padding:.45rem .6rem;text-align:left;vertical-align:top}"
            "th{background:#e2e8f0;color:#0f172a}"
            "tr:nth-child(even) td{background:#f8fafc}"
            "</style></head><body>"
            f"<h1>Laporan Serah Terima & Audit CCTV — {html.escape(project_name)}</h1>"
            f"<p class='meta'>Dibuat: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Total Modul: {len(session.report_sections)}</p>"
            f"{ai_html}"
            f"<section><h2>Topologi Perangkat</h2><ul>{topo_li}</ul></section>"
            + "".join(sections_html)
            + "</body></html>"
        )
        html_path.write_text(doc, encoding="utf-8")
        finalize_user_file_owner(html_path, owner)
        created.append(html_path)

    return created
