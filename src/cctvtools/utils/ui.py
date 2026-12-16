"""Komponen antarmuka Rich, prompt input aman, dan pemilih target IP bersama."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from cctvtools.utils.session import HostRecord, SessionState

console = Console()


def show_module_header(title: str, subtitle: str = "") -> None:
    """Tampilkan header konsisten di bagian atas setiap modul."""
    body = f"[bold cyan]{title}[/bold cyan]"
    if subtitle:
        body += f"\n[dim]{subtitle}[/dim]"
    console.print()
    console.print(Panel(body, border_style="cyan", box=box.ROUNDED, padding=(0, 2)))


def show_error(message: str, title: str = "Error") -> None:
    """Tampilkan panel pesan error yang jelas."""
    console.print(Panel(f"[bold red]{message}[/bold red]", title=title, border_style="red"))


def show_warning(message: str, title: str = "Peringatan") -> None:
    """Tampilkan panel peringatan."""
    console.print(
        Panel(f"[yellow]{message}[/yellow]", title=title, border_style="yellow")
    )


def show_success(message: str, title: str = "Berhasil") -> None:
    """Tampilkan panel konfirmasi sukses."""
    console.print(Panel(f"[green]{message}[/green]", title=title, border_style="green"))


def status_badge(kind: str, label: Optional[str] = None) -> str:
    """Kembalikan badge status berwarna konsisten."""
    styles = {
        "safe": ("bold green", "AMAN"),
        "free": ("bold green", "AMAN / KOSONG"),
        "risk": ("bold red", "BERISIKO"),
        "used": ("bold red", "TERPAKAI"),
        "warn": ("bold yellow", "PERINGATAN"),
        "cctv": ("bold black on cyan", "CCTV"),
        "other": ("dim white", "NON-CCTV"),
        "up": ("bold green", "UP"),
        "down": ("bold red", "DOWN"),
    }
    style, default_text = styles.get(kind, ("white", kind.upper()))
    text = label or default_text
    return f"[{style}]{text}[/{style}]"


def prompt_text(message: str, default: Optional[str] = None) -> str:
    """Wrapper Prompt.ask dengan gaya seragam."""
    if default is not None:
        return Prompt.ask(f"[bold]{message}[/bold]", default=default, console=console).strip()
    return Prompt.ask(f"[bold]{message}[/bold]", console=console).strip()


def prompt_confirm(message: str, default: bool = False) -> bool:
    """Wrapper Confirm.ask dengan gaya seragam."""
    return Confirm.ask(f"[bold]{message}[/bold]", default=default, console=console)


def prompt_int(
    message: str,
    min_val: int,
    max_val: int,
    default: Optional[int] = None,
) -> int:
    """Minta input bilangan bulat dalam rentang tertentu."""
    while True:
        raw = prompt_text(message, default=str(default) if default is not None else None)
        try:
            val = int(raw)
        except ValueError:
            console.print(f"[red]Masukkan angka valid ({min_val}–{max_val}).[/red]")
            continue
        if min_val <= val <= max_val:
            return val
        console.print(f"[red]Pilihan harus antara {min_val} sampai {max_val}.[/red]")


def pause_enter(message: str = "Tekan Enter untuk kembali ke menu utama...") -> None:
    """Jeda sebelum kembali ke menu utama."""
    console.print()
    console.input(f"[dim]{message}[/dim]")


def expand_ip_tokens(raw_input: str) -> list[str]:
    """Parse input string berisi IP tunggal, daftar dipisah koma/spasi, atau CIDR."""
    ips: list[str] = []
    seen: set[str] = set()
    tokens = [t.strip() for t in raw_input.replace(";", ",").replace(" ", ",").split(",") if t.strip()]

    for token in tokens:
        if "/" in token:
            net = ipaddress.IPv4Network(token, strict=False)
            hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
            for host in hosts:
                ip_str = str(host)
                if ip_str not in seen:
                    seen.add(ip_str)
                    ips.append(ip_str)
        else:
            ip_obj = ipaddress.IPv4Address(token)
            ip_str = str(ip_obj)
            if ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
    return ips


def select_target_ips(
    session: SessionState,
    allow_file: bool = True,
    prefer_cctv: bool = True,
    allow_cidr: bool = False,
) -> tuple[list[str], str]:
    """Pemilih daftar IP target terpadu: dari cache sesi, input manual, atau file .txt.

    Mengembalikan tuple (daftar_ip, label_target_untuk_laporan).
    """
    options: list[tuple[str, str]] = []
    if prefer_cctv and session.last_cctv_hosts:
        options.append(
            ("cctv_cache", f"Gunakan daftar CCTV hasil scan terakhir ({len(session.last_cctv_hosts)} perangkat)")
        )
    if session.last_alive_hosts:
        options.append(
            ("all_cache", f"Gunakan semua IP aktif hasil scan terakhir ({len(session.last_alive_hosts)} perangkat)")
        )
    if not prefer_cctv and session.last_cctv_hosts:
        options.append(
            ("cctv_cache", f"Gunakan daftar CCTV hasil scan terakhir ({len(session.last_cctv_hosts)} perangkat)")
        )

    manual_desc = (
        "Input manual IP / daftar IP dipisah koma / CIDR (mis. 192.168.1.10,192.168.1.11 atau 192.168.1.0/24)"
        if allow_cidr
        else "Input manual 1 IP atau beberapa IP dipisah koma (mis. 192.168.1.10,192.168.1.11)"
    )
    options.append(("manual", manual_desc))
    if allow_file:
        options.append(("file", "Muat daftar IP dari file .txt (1 IP per baris)"))

    if len(options) > 1:
        table = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        for idx, (_, desc) in enumerate(options, start=1):
            table.add_row(f"[cyan][{idx}][/cyan]", desc)
        console.print(table)
        choice = prompt_int("Pilih sumber target IP", 1, len(options), default=1)
        selected_mode = options[choice - 1][0]
    else:
        selected_mode = "manual"

    if selected_mode == "cctv_cache":
        ips = [h.ip for h in session.last_cctv_hosts]
        return ips, f"cache_cctv_{len(ips)}ip"

    if selected_mode == "all_cache":
        ips = [h.ip for h in session.last_alive_hosts]
        return ips, f"cache_all_{len(ips)}ip"

    if selected_mode == "file":
        while True:
            path_str = prompt_text("Masukkan path file .txt")
            file_path = Path(path_str).expanduser()
            if not file_path.is_file():
                console.print(f"[red]File tidak ditemukan: {file_path}[/red]")
                continue
            lines = [
                line.strip()
                for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            try:
                ips = expand_ip_tokens(",".join(lines))
            except ValueError as exc:
                console.print(f"[red]Ada format IP tidak valid di file: {exc}[/red]")
                continue
            if not ips:
                console.print("[yellow]File kosong, tidak ada IP yang terbaca.[/yellow]")
                continue
            return ips, file_path.stem

    while True:
        raw = prompt_text("Masukkan target IP")
        if not raw:
            console.print("[red]Target IP tidak boleh kosong.[/red]")
            continue
        if "/" in raw and not allow_cidr:
            console.print("[yellow]Masukkan IP spesifik atau daftar IP dipisah koma.[/yellow]")
            continue
        try:
            ips = expand_ip_tokens(raw)
        except ValueError as exc:
            console.print(f"[red]Format IP tidak valid: {exc}[/red]")
            continue
        if not ips:
            console.print("[red]Tidak ada IP valid yang ditemukan.[/red]")
            continue
        label = ips[0] if len(ips) == 1 else f"{ips[0]}_plus_{len(ips) - 1}"
        return ips, label


def build_host_lookup(session: SessionState) -> dict[str, HostRecord]:
    """Bangun peta IP -> HostRecord dari semua host cache di sesi."""
    lookup: dict[str, HostRecord] = {}
    for host in session.last_alive_hosts:
        lookup[host.ip] = host
    for host in session.last_cctv_hosts:
        lookup[host.ip] = host
    return lookup
