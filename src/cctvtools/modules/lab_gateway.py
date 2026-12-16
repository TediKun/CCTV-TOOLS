"""Modul 30: Manajemen Firewall (nftables) & QoS Bandwidth (tc) Lokal untuk Gateway Lab."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from rich import box
from rich.panel import Panel
from rich.table import Table

from cctvtools.utils.network import choose_interface, require_binaries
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

NFT_LAB_TABLE = "cctvtools_lab"
NFT_LAB_CHAIN = "forward"
IP_FORWARD_PROC_PATH = Path("/proc/sys/net/ipv4/ip_forward")


def read_ip_forward_state() -> Optional[str]:
    """Baca nilai sysctl net.ipv4.ip_forward ('0' atau '1') secara aman."""
    try:
        if IP_FORWARD_PROC_PATH.is_file():
            return IP_FORWARD_PROC_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    try:
        res = subprocess.run(
            ["sysctl", "-n", "net.ipv4.ip_forward"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def set_ip_forward_state(enabled: bool) -> tuple[bool, str]:
    """Aktifkan atau nonaktifkan IPv4 forwarding sementara di host Linux ini."""
    val = "1" if enabled else "0"
    try:
        IP_FORWARD_PROC_PATH.write_text(val + "\n", encoding="utf-8")
        return True, f"IPv4 forwarding diatur ke {val}."
    except OSError:
        pass

    if shutil.which("sysctl"):
        try:
            res = subprocess.run(
                ["sysctl", "-w", f"net.ipv4.ip_forward={val}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=4,
            )
            if res.returncode == 0:
                return True, f"IPv4 forwarding diatur ke {val}."
            return False, res.stderr.strip() or "Gagal menjalankan sysctl."
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, str(exc)

    return False, "Tidak dapat menulis /proc/sys/net/ipv4/ip_forward (butuh root)."


def build_nft_table_ensure_cmds() -> list[list[str]]:
    """Bangun perintah nftables untuk membuat tabel/chain terisolasi milik cctvtools."""
    return [
        ["nft", "add", "table", "inet", NFT_LAB_TABLE],
        [
            "nft",
            "add",
            "chain",
            "inet",
            NFT_LAB_TABLE,
            NFT_LAB_CHAIN,
            "{ type filter hook forward priority 0 ; policy accept ; }",
        ],
    ]


def build_nft_isolation_cmds(target_ip: str) -> list[list[str]]:
    """Bangun perintah nftables untuk mengisolasi lalu lintas forward dari/ke IP lab."""
    ip_str = str(ipaddress.IPv4Address(target_ip.strip()))
    comment = f"cctvtools_lab_{ip_str}"
    cmds = build_nft_table_ensure_cmds()
    cmds.append(
        [
            "nft",
            "add",
            "rule",
            "inet",
            NFT_LAB_TABLE,
            NFT_LAB_CHAIN,
            "ip",
            "saddr",
            ip_str,
            "drop",
            "comment",
            f'"{comment}"',
        ]
    )
    cmds.append(
        [
            "nft",
            "add",
            "rule",
            "inet",
            NFT_LAB_TABLE,
            NFT_LAB_CHAIN,
            "ip",
            "daddr",
            ip_str,
            "drop",
            "comment",
            f'"{comment}"',
        ]
    )
    return cmds


def build_nft_cleanup_cmd() -> list[str]:
    """Bangun perintah penghapusan bersih hanya tabel khusus cctvtools_lab."""
    return ["nft", "delete", "table", "inet", NFT_LAB_TABLE]


def build_tc_ratelimit_cmds(
    iface: str,
    target_ip: str,
    rate_kbps: int,
    class_minor: int = 10,
    has_htb_root: bool = False,
    add_filters: bool = True,
) -> list[list[str]]:
    """Bangun rangkaian perintah 'tc' HTB untuk membatasi bandwidth IP lab pada interface."""
    if not iface or iface.strip() == "lo":
        raise ValueError("Interface tidak valid atau loopback (lo) tidak didukung.")
    if rate_kbps < 8:
        raise ValueError("Batas kecepatan minimal adalah 8 kbps.")
    if not (2 <= class_minor <= 999):
        raise ValueError("Nomor minor class harus antara 2 sampai 999.")

    ip_str = str(ipaddress.IPv4Address(target_ip.strip()))
    cmds: list[list[str]] = []
    if not has_htb_root:
        # default 0 = trafik lain di luar IP terfilter lewat langsung tanpa throttle
        cmds.append(["tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "0"])

    cmds.extend(
        [
            [
                "tc",
                "class",
                "replace",
                "dev",
                iface,
                "parent",
                "1:",
                "classid",
                f"1:{class_minor}",
                "htb",
                "rate",
                f"{rate_kbps}kbit",
                "ceil",
                f"{rate_kbps}kbit",
            ],
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                iface,
                "parent",
                f"1:{class_minor}",
                "handle",
                f"{class_minor}:",
                "sfq",
                "perturb",
                "10",
            ],
        ]
    )
    if add_filters:
        cmds.extend(
            [
                [
                    "tc",
                    "filter",
                    "add",
                    "dev",
                    iface,
                    "protocol",
                    "ip",
                    "parent",
                    "1:",
                    "prio",
                    "1",
                    "u32",
                    "match",
                    "ip",
                    "dst",
                    f"{ip_str}/32",
                    "flowid",
                    f"1:{class_minor}",
                ],
                [
                    "tc",
                    "filter",
                    "add",
                    "dev",
                    iface,
                    "protocol",
                    "ip",
                    "parent",
                    "1:",
                    "prio",
                    "1",
                    "u32",
                    "match",
                    "ip",
                    "src",
                    f"{ip_str}/32",
                    "flowid",
                    f"1:{class_minor}",
                ],
            ]
        )
    return cmds


def _run_capture(cmd: list[str], timeout: float = 4.0) -> Optional[subprocess.CompletedProcess[str]]:
    """Jalankan subprocess aman dengan penanganan timeout dan OS error."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _has_tc_htb_root(iface: str) -> bool:
    """Cek apakah interface sudah memiliki root qdisc htb handle 1:."""
    res = _run_capture(["tc", "qdisc", "show", "dev", iface], timeout=3.0)
    return bool(res and "qdisc htb 1:" in res.stdout)


def _find_existing_tc_minor(iface: str, ip_str: str) -> Optional[int]:
    """Cari minor class ID yang sudah terpasang untuk IP tertentu di 'tc filter show'."""
    try:
        norm_ip = str(ipaddress.IPv4Address(ip_str.strip()))
    except ValueError:
        return None
    hex_ip = "".join(f"{int(o):02x}" for o in norm_ip.split("."))
    res = _run_capture(["tc", "filter", "show", "dev", iface], timeout=3.0)
    if res is None or not res.stdout:
        return None

    current_minor: Optional[int] = None
    for raw_line in res.stdout.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("filter "):
            m = re.search(r"\bflowid\s+1:(\d+)\b", stripped)
            current_minor = int(m.group(1)) if m else None
        if current_minor is not None and f"match {hex_ip}/ffffffff" in stripped.lower():
            return current_minor
    return None


def _has_nft_isolation_rule(ip_str: str) -> bool:
    """Cek apakah IP sudah memiliki aturan drop pada tabel inet cctvtools_lab."""
    res = _run_capture(["nft", "list", "table", "inet", NFT_LAB_TABLE], timeout=3.0)
    if res is None or res.returncode != 0:
        return False
    out = res.stdout or ""
    return f"cctvtools_lab_{ip_str}" in out or f"ip saddr {ip_str} drop" in out


def _next_tc_minor(iface: str) -> int:
    """Cari minor class ID berikutnya yang belum terpakai di 'tc class show'."""
    used: set[int] = set()
    res = _run_capture(["tc", "class", "show", "dev", iface], timeout=3.0)
    if res is not None:
        for m in re.finditer(r"\bclass\s+htb\s+1:(\d+)\b", res.stdout):
            used.add(int(m.group(1)))
    for cand in range(10, 999):
        if cand not in used:
            return cand
    return 999


def _run_commands(cmds: list[list[str]]) -> tuple[bool, str]:
    """Eksekusi daftar perintah secara berurutan; hentikan bila ada yang gagal."""
    for cmd in cmds:
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"Gagal menjalankan {' '.join(cmd)}: {exc}"
        if res.returncode != 0:
            detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
            return False, f"{' '.join(cmd)} -> {detail}"
    return True, ""


def cleanup_lab_gateway(session: SessionState) -> tuple[bool, list[str]]:
    """Hapus seluruh aturan sementara Gateway Lab (tabel nft & qdisc tc) milik sesi."""
    notes: list[str] = []
    ok_all = True

    if session.lab_nft_active and shutil.which("nft"):
        try:
            res = subprocess.run(
                build_nft_cleanup_cmd(),
                capture_output=True,
                text=True,
                check=False,
                timeout=4,
            )
            if res.returncode == 0 or "does not exist" in (res.stderr or "").lower():
                session.lab_nft_active = False
                notes.append(f"Tabel nft 'inet {NFT_LAB_TABLE}' dibersihkan.")
            else:
                ok_all = False
                notes.append(f"Gagal hapus tabel nft: {res.stderr.strip()}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            ok_all = False
            notes.append(f"Error hapus tabel nft: {exc}")

    if session.active_lab_tc_ifaces and shutil.which("tc"):
        for iface in sorted(list(session.active_lab_tc_ifaces)):
            try:
                res = subprocess.run(
                    ["tc", "qdisc", "del", "dev", iface, "root"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=4,
                )
                stderr_l = (res.stderr or "").lower()
                if res.returncode == 0 or "cannot delete qdisc with handle of zero" in stderr_l or "no such file" in stderr_l:
                    session.active_lab_tc_ifaces.discard(iface)
                    notes.append(f"Qdisc tc pada {iface} dihapus.")
                else:
                    ok_all = False
                    notes.append(f"Gagal hapus tc di {iface}: {res.stderr.strip()}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                ok_all = False
                notes.append(f"Error hapus tc di {iface}: {exc}")

    if session.initial_ip_forward is not None:
        want_enabled = session.initial_ip_forward == "1"
        ok_fwd, msg_fwd = set_ip_forward_state(want_enabled)
        if ok_fwd:
            session.initial_ip_forward = None
            notes.append(msg_fwd)
        else:
            ok_all = False
            notes.append(msg_fwd)

    return ok_all, notes


def _show_active_rules(iface_name: Optional[str]) -> None:
    """Tampilkan aturan nftables cctvtools_lab & tc qdisc/class saat ini."""
    console.print("\n[bold cyan]Aturan Firewall Gateway Lab (nftables):[/bold cyan]")
    if shutil.which("nft") is None:
        console.print("[dim]Binary 'nft' belum terpasang (sudo pacman -S nftables).[/dim]")
    else:
        res = _run_capture(["nft", "list", "table", "inet", NFT_LAB_TABLE], timeout=4.0)
        if res is None:
            console.print("[yellow]Gagal membaca aturan nftables (timeout atau izin ditolak).[/yellow]")
        elif res.returncode == 0 and res.stdout.strip():
            console.print(Panel(res.stdout.strip(), border_style="yellow", box=box.ROUNDED))
        else:
            console.print(f"[dim]Tidak ada tabel 'inet {NFT_LAB_TABLE}' aktif.[/dim]")

    if iface_name and shutil.which("tc"):
        console.print(f"\n[bold cyan]Aturan QoS Bandwidth (tc pada {iface_name}):[/bold cyan]")
        res_q = _run_capture(["tc", "class", "show", "dev", iface_name], timeout=4.0)
        res_f = _run_capture(["tc", "filter", "show", "dev", iface_name], timeout=4.0)
        combined = "\n".join(
            x.stdout.strip() for x in (res_q, res_f) if x is not None and x.stdout.strip()
        )
        if combined:
            console.print(Panel(combined, border_style="yellow", box=box.ROUNDED))
        else:
            console.print(f"[dim]Tidak ada class/filter tc aktif pada {iface_name}.[/dim]")


def run_module(session: SessionState) -> None:
    """Modul 30: Manajemen Firewall & QoS Lokal saat laptop menjadi Gateway Lab."""
    show_module_header(
        "Modul 30: Gateway Lab Firewall & QoS Lokal (nftables / tc)",
        "Kendali bandwidth (tc HTB) & isolasi forwarding IP (nftables) saat laptop bertindak sebagai router lab",
    )
    if not require_binaries("ip"):
        return

    console.print(
        Panel(
            "[yellow]Catatan Cakupan:[/yellow] Modul ini hanya mengontrol lalu lintas yang melewati "
            "interface laptop Arch Linux Anda saat bertindak sebagai [bold]Gateway / Router / Hotspot Lab[/bold] "
            "(tanpa ARP spoofing).",
            border_style="yellow",
            box=box.ROUNDED,
        )
    )

    iface = choose_interface(session, allow_down=False, prefer_wired=True)
    if iface is None:
        return

    while True:
        fwd_state = read_ip_forward_state()
        fwd_txt = "[green]AKTIF (1)[/green]" if fwd_state == "1" else "[dim]MATI (0)[/dim]"
        nft_txt = "[yellow]AKTIF[/yellow]" if session.lab_nft_active else "[dim]Tidak ada[/dim]"
        tc_txt = (
            f"[yellow]{', '.join(sorted(session.active_lab_tc_ifaces))}[/yellow]"
            if session.active_lab_tc_ifaces
            else "[dim]Tidak ada[/dim]"
        )
        console.print(
            Panel(
                f"Interface Target : [bold cyan]{iface.name}[/bold cyan]\n"
                f"IPv4 Forwarding  : {fwd_txt}\n"
                f"Isolasi nftables : {nft_txt}\n"
                f"QoS Bandwidth tc : {tc_txt}",
                title="Status Gateway Lab Lokal",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )

        menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        menu.add_row("[cyan][1][/cyan]", "Aktifkan / Nonaktifkan IPv4 Forwarding (Router Lab)")
        menu.add_row("[cyan][2][/cyan]", "Batasi Bandwidth IP Klien Lab (tc HTB kbps)")
        menu.add_row("[cyan][3][/cyan]", "Isolasi Forwarding IP Klien di Gateway (nftables)")
        menu.add_row("[cyan][4][/cyan]", "Lihat Aturan Firewall & QoS Aktif")
        menu.add_row("[cyan][5][/cyan]", "Reset / Hapus Semua Aturan Gateway Lab (Cleanup 1 Klik)")
        menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
        console.print(menu)

        choice = prompt_int("Pilih aksi Gateway Lab", 0, 5, default=0)
        if choice == 0:
            return

        if choice == 1:
            current = read_ip_forward_state()
            if session.initial_ip_forward is None and current is not None:
                session.initial_ip_forward = current
            enable = current != "1"
            ok, msg = set_ip_forward_state(enable)
            if ok:
                show_success(msg)
            else:
                show_error(msg)
        elif choice == 2:
            if not require_binaries("tc"):
                continue
            raw_ip = prompt_text("Masukkan IP klien/kamera lab (contoh: 192.168.10.50)")
            rate_kbps = prompt_int("Batas bandwidth (kbps, contoh 512 atau 2000)", 8, 1_000_000, default=1000)
            has_root = _has_tc_htb_root(iface.name)
            existing_minor = _find_existing_tc_minor(iface.name, raw_ip) if has_root else None
            minor = existing_minor if existing_minor is not None else (_next_tc_minor(iface.name) if has_root else 10)
            try:
                cmds = build_tc_ratelimit_cmds(
                    iface=iface.name,
                    target_ip=raw_ip,
                    rate_kbps=rate_kbps,
                    class_minor=minor,
                    has_htb_root=has_root,
                    add_filters=existing_minor is None,
                )
            except ValueError as exc:
                show_error(str(exc))
                continue

            ok, err = _run_commands(cmds)
            if ok:
                session.active_lab_tc_ifaces.add(iface.name)
                verb = "diperbarui" if existing_minor is not None else "dipasang"
                show_success(
                    f"Batas bandwidth {rate_kbps} kbps {verb} untuk {raw_ip.strip()} di {iface.name} (class 1:{minor})."
                )
            else:
                show_error(err)
        elif choice == 3:
            if not require_binaries("nft"):
                continue
            raw_ip = prompt_text("Masukkan IP klien lab yang ingin diisolasi di forwarding gateway")
            try:
                norm_ip = str(ipaddress.IPv4Address(raw_ip.strip()))
                cmds = build_nft_isolation_cmds(norm_ip)
            except ValueError:
                show_error("Format alamat IPv4 tidak valid.")
                continue

            if _has_nft_isolation_rule(norm_ip):
                show_warning(f"IP {norm_ip} sudah memiliki aturan isolasi di tabel inet {NFT_LAB_TABLE}.")
                continue

            if read_ip_forward_state() != "1":
                show_warning("IPv4 forwarding saat ini MATI (0). Aturan forwarding berlaku saat routing antar-interface aktif.")

            ok, err = _run_commands(cmds)
            if ok:
                session.lab_nft_active = True
                show_success(
                    f"Aturan isolasi forwarding (inet {NFT_LAB_TABLE}) ditambahkan untuk {norm_ip}."
                )
            else:
                show_error(err)
        elif choice == 4:
            _show_active_rules(iface.name)
        elif choice == 5:
            if prompt_confirm("Hapus seluruh aturan nftables/tc sementara milik cctvtools?", default=True):
                ok, notes = cleanup_lab_gateway(session)
                msg = "\n".join(notes) if notes else "Tidak ada aturan aktif yang perlu dihapus."
                if ok:
                    show_success(msg, title="Cleanup Selesai")
                else:
                    show_warning(msg, title="Cleanup Parsial")
