"""Utilitas jaringan, pengecekan dependensi Arch Linux, topologi, dan probe ARP/ICMP."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

from rich import box
from rich.table import Table

from cctvtools.utils.session import PortRecord, SessionState
from cctvtools.utils.ui import console, prompt_confirm, prompt_int, prompt_text, show_error

ARCH_DEPENDENCIES: dict[str, str] = {
    "nmap": "nmap",
    "ip": "iproute2",
    "arping": "iputils",
    "ping": "iputils",
    "ethtool": "ethtool",
    "tcpdump": "tcpdump",
    "nmcli": "networkmanager",
}

OPTIONAL_ARCH_DEPENDENCIES: dict[str, str] = {
    "ffprobe": "ffmpeg",
    "ffmpeg": "ffmpeg",
}

# Prefix MAC (3 byte uppercase dipisah ':') untuk vendor CCTV & jaringan umum sebagai fallback.
KNOWN_OUI_PREFIXES: dict[str, str] = {
    "00:12:12": "Hikvision",
    "18:68:CB": "Hikvision",
    "28:57:BE": "Hikvision",
    "44:19:B6": "Hikvision",
    "4C:BD:8F": "Hikvision",
    "54:C4:15": "Hikvision",
    "64:DB:8B": "Hikvision",
    "80:7C:62": "Hikvision",
    "A4:14:37": "Hikvision",
    "BC:AD:28": "Hikvision",
    "C0:56:E3": "Hikvision",
    "C4:2F:90": "Hikvision",
    "D4:E8:53": "Hikvision",
    "E0:BA:AD": "Hikvision",
    "08:ED:ED": "Dahua Technology",
    "14:A7:8B": "Dahua Technology",
    "24:52:6A": "Dahua Technology",
    "38:AF:29": "Dahua Technology",
    "3C:EF:8C": "Dahua Technology",
    "4C:11:BF": "Dahua Technology",
    "6C:1C:71": "Dahua Technology",
    "90:02:A9": "Dahua Technology",
    "A0:BD:1D": "Dahua Technology",
    "BC:32:5F": "Dahua Technology",
    "E0:50:8B": "Dahua Technology",
    "F8:CE:07": "Dahua Technology",
    "48:EA:63": "Uniview (Zhejiang Uniview)",
    "6C:F1:7E": "Uniview (Zhejiang Uniview)",
    "C4:79:05": "Uniview (Zhejiang Uniview)",
    "00:40:8C": "Axis Communications",
    "AC:CC:8E": "Axis Communications",
    "B8:A4:4F": "Axis Communications",
    "00:09:18": "Hanwha Vision (Techwin)",
    "00:16:6C": "Hanwha Vision (Samsung)",
    "EC:71:DB": "Reolink",
    "B0:C5:54": "D-Link Camera",
    "00:1C:F0": "D-Link",
    "50:C7:BF": "TP-Link / Tapo",
    "B0:95:75": "TP-Link / Tapo",
    "E8:48:B8": "TP-Link / Tapo",
    "00:0C:43": "XMeye / Ralink IPC",
    "00:12:41": "XMeye / Xiongmai",
    "44:01:BB": "Tiandy",
    "00:02:D1": "Vivotek",
    "00:07:5F": "Bosch Security",
}

CCTV_KEYWORDS: tuple[str, ...] = (
    "hikvision",
    "dahua",
    "uniview",
    "axis",
    "hanwha",
    "techwin",
    "vivotek",
    "reolink",
    "tiandy",
    "ezviz",
    "imou",
    "tapo",
    "xmeye",
    "netsurveillance",
    "xiongmai",
    "bosch",
    "ip camera",
    "ipcam",
    "network camera",
    "dome camera",
    "bullet camera",
    "nvr",
    "dvr",
    "xvr",
    "onvif",
    "rtsp",
    "web service",
    "video server",
    "ipc",
)

CCTV_SIGNIFICANT_PORTS: set[int] = {554, 8000, 37777, 34567, 8899}


@dataclass
class InterfaceInfo:
    """Informasi lengkap satu interface jaringan pada host Linux."""

    name: str
    operstate: str
    is_up: bool
    mac: str = ""
    is_wireless: bool = False
    is_vlan: bool = False
    link_kind: str = ""
    ipv4_cidrs: list[str] = field(default_factory=list)
    gateway: Optional[str] = None

    @property
    def primary_cidr(self) -> Optional[str]:
        """Alamat IPv4/CIDR pertama pada interface."""
        return self.ipv4_cidrs[0] if self.ipv4_cidrs else None

    @property
    def primary_ip(self) -> Optional[str]:
        """Alamat IPv4 tanpa prefix pada interface."""
        if not self.ipv4_cidrs:
            return None
        return self.ipv4_cidrs[0].split("/", 1)[0]

    @property
    def network_cidr(self) -> Optional[str]:
        """Subnet CIDR (mis. 192.168.1.0/24) dari IP utama interface."""
        if not self.ipv4_cidrs:
            return None
        iface = ipaddress.IPv4Interface(self.ipv4_cidrs[0])
        return str(iface.network)

    @property
    def media_label(self) -> str:
        """Label jenis antarmuka untuk tampilan tabel."""
        if self.is_vlan:
            return "VLAN"
        if self.is_wireless:
            return "Wi-Fi"
        return "Kabel LAN"


@dataclass
class TopologyInfo:
    """Ringkasan topologi jaringan lokal untuk header dan pemilihan target."""

    interfaces: list[InterfaceInfo] = field(default_factory=list)
    default_gateway: Optional[str] = None
    default_interface: Optional[str] = None
    extra_routes: list[str] = field(default_factory=list)
    vlan_hints: list[str] = field(default_factory=list)

    def get_interface(self, name: str) -> Optional[InterfaceInfo]:
        """Cari InterfaceInfo berdasarkan nama."""
        for iface in self.interfaces:
            if iface.name == name:
                return iface
        return None

    @property
    def active_interfaces(self) -> list[InterfaceInfo]:
        """Daftar interface yang berstatus UP atau punya alamat IPv4."""
        return [i for i in self.interfaces if i.is_up or i.ipv4_cidrs]


def find_missing_dependencies(
    binaries: Optional[list[str]] = None,
) -> dict[str, str]:
    """Cek keberadaan binary sistem dan kembalikan map {binary: nama_paket_pacman}."""
    all_map = {**ARCH_DEPENDENCIES, **OPTIONAL_ARCH_DEPENDENCIES}
    targets = binaries or list(ARCH_DEPENDENCIES.keys())
    missing: dict[str, str] = {}
    for binary in targets:
        if shutil.which(binary) is None:
            missing[binary] = all_map.get(binary, binary)
    return missing


def format_pacman_install_cmd(packages: list[str]) -> str:
    """Format perintah instalasi pacman untuk daftar paket tanpa duplikat."""
    unique_pkgs = list(dict.fromkeys(packages))
    return f"sudo pacman -S {' '.join(unique_pkgs)}"


def require_binaries(*binaries: str) -> bool:
    """Pastikan binary yang dibutuhkan modul tersedia; tampilkan pesan pacman jika belum."""
    missing = find_missing_dependencies(list(binaries))
    if not missing:
        return True
    missing_bins = ", ".join(missing.keys())
    cmd = format_pacman_install_cmd(list(missing.values()))
    show_error(
        f"Dependensi sistem belum terpasang: [white]{missing_bins}[/white]\n\n"
        f"Silakan instal terlebih dahulu di Arch Linux dengan perintah:\n"
        f"[bold cyan]{cmd}[/bold cyan]",
        title="Dependensi Tidak Lengkap",
    )
    return False


def lookup_oui_vendor(mac: str) -> str:
    """Cari nama vendor dari prefix 3-byte MAC address jika tersedia di tabel lokal."""
    if not mac:
        return ""
    cleaned = mac.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) < 3:
        return ""
    prefix = ":".join(parts[:3])
    return KNOWN_OUI_PREFIXES.get(prefix, "")


def classify_cctv_device(
    vendor: str = "",
    device_hint: str = "",
    ports: Optional[list[PortRecord]] = None,
) -> tuple[bool, str]:
    """Tentukan apakah perangkat terindikasi sebagai perangkat CCTV."""
    combined = f"{vendor} {device_hint}".lower()
    for kw in CCTV_KEYWORDS:
        if kw in combined:
            return True, f"Cocok kata kunci '{kw}'"

    if ports:
        open_nums = {p.port for p in ports if p.state == "open"}
        matched_ports = sorted(open_nums & CCTV_SIGNIFICANT_PORTS)
        if matched_ports:
            return True, f"Port CCTV terbuka ({','.join(str(p) for p in matched_ports)})"
        for p in ports:
            svc_text = f"{p.service} {p.product} {p.extrainfo} {' '.join(p.scripts.values())}".lower()
            for kw in CCTV_KEYWORDS:
                if kw in svc_text:
                    return True, f"Banner layanan '{kw}'"

    return False, ""


def ip_sort_key(ip: str) -> tuple[int, ...]:
    """Kunci pengurutan numerik alamat IPv4."""
    try:
        return tuple(int(part) for part in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def group_free_ips(
    network_cidr: str,
    used_ips: set[str],
    max_enumerate: int = 4096,
) -> tuple[int, int, list[str]]:
    """Kelompokkan IP kosong dalam subnet menjadi rentang yang ringkas.

    Mengembalikan (total_usable, free_count, list_rentang_string).
    """
    net = ipaddress.IPv4Network(network_cidr, strict=False)
    if net.prefixlen >= 31:
        all_hosts = [str(ip) for ip in net]
    else:
        all_hosts = [str(ip) for ip in net.hosts()]

    total_usable = len(all_hosts)
    if total_usable > max_enumerate:
        # Hindari enumerasi jutaan IP pada /8 atau /16
        used_in_net = sum(
            1 for ip in used_ips if ipaddress.IPv4Address(ip) in net
        )
        free_count = max(0, total_usable - used_in_net)
        return (
            total_usable,
            free_count,
            [f"(Subnet terlalu besar /{net.prefixlen}: {free_count} IP kosong tidak dirinci per rentang)"],
        )

    free_ips = [ip for ip in all_hosts if ip not in used_ips]
    free_count = len(free_ips)
    if not free_ips:
        return total_usable, 0, []

    ranges: list[str] = []
    start = int(ipaddress.IPv4Address(free_ips[0]))
    prev = start

    for ip_str in free_ips[1:]:
        curr = int(ipaddress.IPv4Address(ip_str))
        if curr == prev + 1:
            prev = curr
        else:
            ranges.append(_format_ip_range(start, prev))
            start = curr
            prev = curr
    ranges.append(_format_ip_range(start, prev))
    return total_usable, free_count, ranges


def _format_ip_range(start_int: int, end_int: int) -> str:
    """Format rentang integer IPv4 menjadi tunggal atau 'awal - akhir'."""
    s = str(ipaddress.IPv4Address(start_int))
    if start_int == end_int:
        return s
    e = str(ipaddress.IPv4Address(end_int))
    return f"{s} - {e}"


def get_network_topology() -> TopologyInfo:
    """Baca interface aktif, alamat IP, gateway default, dan indikasi VLAN/rute via iproute2."""
    topo = TopologyInfo()
    if shutil.which("ip") is None:
        return topo

    addr_data = _run_ip_json(["ip", "-j", "addr", "show"])
    route_data = _run_ip_json(["ip", "-j", "route", "show"])

    if addr_data is None:
        return _get_topology_fallback()

    iface_gateways: dict[str, str] = {}
    if route_data:
        for route in route_data:
            dst = route.get("dst", "")
            dev = route.get("dev", "")
            gw = route.get("gateway")
            if dst == "default" and gw:
                if not topo.default_gateway:
                    topo.default_gateway = gw
                    topo.default_interface = dev
                if dev:
                    iface_gateways[dev] = gw
            elif dst and dst != "default":
                if gw:
                    topo.extra_routes.append(f"{dst} via {gw} ({dev})")
                elif dev:
                    topo.extra_routes.append(f"{dst} dev {dev}")

    for entry in addr_data:
        name = entry.get("ifname", "")
        if not name or name == "lo":
            continue

        flags = set(entry.get("flags", []))
        operstate = str(entry.get("operstate", "UNKNOWN")).upper()
        is_up = "UP" in flags and operstate in {"UP", "UNKNOWN"}
        if operstate == "UP":
            is_up = True

        mac = str(entry.get("address", "")).upper()
        linkinfo = entry.get("linkinfo") or {}
        link_kind = str(linkinfo.get("info_kind", ""))
        is_vlan = link_kind == "vlan" or ("." in name and name.split(".")[-1].isdigit())
        is_wireless = (
            Path(f"/sys/class/net/{name}/wireless").exists()
            or link_kind == "wlan"
            or name.startswith("wl")
        )

        ipv4_cidrs: list[str] = []
        for addr in entry.get("addr_info", []):
            if addr.get("family") == "inet" and addr.get("local"):
                prefix = addr.get("prefixlen", 24)
                ipv4_cidrs.append(f"{addr['local']}/{prefix}")

        if is_vlan:
            topo.vlan_hints.append(f"Interface VLAN: {name}")

        topo.interfaces.append(
            InterfaceInfo(
                name=name,
                operstate=operstate,
                is_up=is_up,
                mac=mac,
                is_wireless=is_wireless,
                is_vlan=is_vlan,
                link_kind=link_kind,
                ipv4_cidrs=ipv4_cidrs,
                gateway=iface_gateways.get(name),
            )
        )

    # Catat rute non-lokal / subnet tambahan di luar IP utama laptop
    own_nets = set()
    for iface in topo.interfaces:
        for cidr in iface.ipv4_cidrs:
            own_nets.add(str(ipaddress.IPv4Interface(cidr).network))

    for route in topo.extra_routes:
        subnet_token = route.split()[0]
        if subnet_token not in own_nets and not subnet_token.startswith("169.254."):
            topo.vlan_hints.append(f"Rute lain: {route}")

    # Deduplikasi extra_routes & vlan_hints
    topo.extra_routes = list(dict.fromkeys(topo.extra_routes))
    topo.vlan_hints = list(dict.fromkeys(topo.vlan_hints))
    return topo


def _run_ip_json(cmd: list[str]) -> Optional[list[dict]]:
    """Jalankan perintah ip -j dan parse output JSON-nya."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        data = json.loads(res.stdout)
        return data if isinstance(data, list) else None
    except (OSError, json.JSONDecodeError, subprocess.TimeoutExpired):
        return None


def _get_topology_fallback() -> TopologyInfo:
    """Fallback sederhana jika iproute2 tidak mendukung flag -j."""
    topo = TopologyInfo()
    try:
        route_res = subprocess.run(
            ["ip", "route", "show"], capture_output=True, text=True, check=False, timeout=5
        )
        for line in route_res.stdout.splitlines():
            parts = line.split()
            if parts[:2] == ["default", "via"] and len(parts) >= 5:
                topo.default_gateway = parts[2]
                if "dev" in parts:
                    topo.default_interface = parts[parts.index("dev") + 1]
    except (OSError, subprocess.TimeoutExpired):
        pass

    try:
        addr_res = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        by_iface: dict[str, list[str]] = {}
        for line in addr_res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[1] != "lo":
                by_iface.setdefault(parts[1], []).append(parts[3])
        for name, cidrs in by_iface.items():
            topo.interfaces.append(
                InterfaceInfo(
                    name=name,
                    operstate="UP",
                    is_up=True,
                    is_wireless=name.startswith("wl"),
                    ipv4_cidrs=cidrs,
                )
            )
    except (OSError, subprocess.TimeoutExpired):
        pass

    return topo


def choose_interface(
    session: SessionState,
    topo: Optional[TopologyInfo] = None,
    allow_down: bool = False,
    prefer_wired: bool = True,
    prompt_label: str = "Pilih interface jaringan target",
) -> Optional[InterfaceInfo]:
    """Tampilkan daftar interface yang tersedia dan biarkan pengguna memilih."""
    topo = topo or get_network_topology()
    candidates = topo.interfaces if allow_down else [i for i in topo.interfaces if i.is_up]
    if not candidates:
        candidates = topo.interfaces

    if not candidates:
        show_error("Tidak ada interface jaringan non-loopback yang terdeteksi.")
        return None

    # Urutkan agar interface kabel UP / pilihan sesi berada di atas
    def sort_score(iface: InterfaceInfo) -> tuple[int, int, int, str]:
        sticky = 0 if iface.name == session.selected_interface else 1
        up_score = 0 if iface.is_up else 1
        wired_score = 0 if (prefer_wired and not iface.is_wireless) else 1
        return (sticky, up_score, wired_score, iface.name)

    candidates = sorted(candidates, key=sort_score)
    if len(candidates) == 1:
        chosen = candidates[0]
        session.selected_interface = chosen.name
        console.print(
            f"[dim]Interface otomatis terpilih:[/dim] [cyan]{chosen.name}[/cyan] "
            f"({chosen.media_label}, {chosen.operstate})"
        )
        return chosen

    table = Table(title="Daftar Interface Jaringan", box=box.ROUNDED)
    table.add_column("No", style="cyan", justify="right")
    table.add_column("Interface", style="bold")
    table.add_column("Jenis")
    table.add_column("Status")
    table.add_column("IP Address")
    table.add_column("MAC")

    for idx, iface in enumerate(candidates, start=1):
        status_str = "[green]UP[/green]" if iface.is_up else f"[yellow]{iface.operstate}[/yellow]"
        ips_str = ", ".join(iface.ipv4_cidrs) if iface.ipv4_cidrs else "[dim](Belum ada IP)[/dim]"
        table.add_row(
            str(idx),
            iface.name,
            iface.media_label,
            status_str,
            ips_str,
            iface.mac or "-",
        )
    console.print(table)

    choice = prompt_int(prompt_label, 1, len(candidates), default=1)
    chosen = candidates[choice - 1]
    session.selected_interface = chosen.name
    return chosen


def select_subnet_target(
    session: SessionState,
    topo: Optional[TopologyInfo] = None,
) -> tuple[str, bool, Optional[str]]:
    """Pilih subnet lokal dari interface aktif atau input manual CIDR (lintas VLAN).

    Mengembalikan (subnet_cidr, is_local_subnet, matching_interface_name).
    """
    topo = topo or get_network_topology()
    local_options: list[tuple[str, str, str]] = []
    seen_nets: set[str] = set()

    for iface in topo.interfaces:
        for cidr in iface.ipv4_cidrs:
            net_str = str(ipaddress.IPv4Interface(cidr).network)
            if net_str not in seen_nets:
                seen_nets.add(net_str)
                local_options.append((net_str, iface.name, iface.media_label))

    menu_rows: list[tuple[str, str, bool, Optional[str]]] = []
    for net_str, ifname, media in local_options:
        menu_rows.append((net_str, f"Subnet lokal {net_str} (via {ifname} - {media})", True, ifname))

    if session.last_scan_subnet and session.last_scan_subnet not in seen_nets:
        menu_rows.append(
            (
                session.last_scan_subnet,
                f"Subnet scan terakhir ({session.last_scan_subnet})",
                False,
                None,
            )
        )

    if menu_rows:
        table = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        for idx, (_, desc, _, _) in enumerate(menu_rows, start=1):
            table.add_row(f"[cyan][{idx}][/cyan]", desc)
        manual_idx = len(menu_rows) + 1
        table.add_row(f"[cyan][{manual_idx}][/cyan]", "Input manual CIDR (mis. untuk lintas VLAN: 10.20.30.0/24)")
        console.print(table)

        choice = prompt_int("Pilih target subnet", 1, manual_idx, default=1)
        if choice <= len(menu_rows):
            net_str, _, is_local, ifname = menu_rows[choice - 1]
            return net_str, is_local, ifname

    while True:
        raw = prompt_text("Masukkan target subnet CIDR (contoh: 192.168.1.0/24)")
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
        except ValueError:
            console.print("[red]Format CIDR tidak valid. Contoh benar: 192.168.1.0/24[/red]")
            continue

        if net.prefixlen < 22:
            console.print(
                f"[yellow]Perhatian: Subnet /{net.prefixlen} memiliki {net.num_addresses:,} alamat IP "
                f"dan proses scan bisa memakan waktu lama.[/yellow]"
            )
            if not prompt_confirm("Tetap lanjutkan dengan subnet ini?", default=False):
                continue

        net_str = str(net)
        matched_if = None
        is_local = False
        for opt_net, ifname, _ in local_options:
            if opt_net == net_str:
                is_local = True
                matched_if = ifname
                break
        return net_str, is_local, matched_if


@lru_cache(maxsize=1)
def detect_arping_flavor() -> str:
    """Deteksi apakah arping berasal dari iputils (Arch default) atau Habets."""
    try:
        res = subprocess.run(
            ["arping", "-V"], capture_output=True, text=True, check=False, timeout=3
        )
        out = f"{res.stdout}\n{res.stderr}".lower()
        if "iputils" in out:
            return "iputils"
        if "thomas habets" in out or "habets" in out:
            return "habets"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "iputils"


def run_arping(
    ip: str,
    interface: Optional[str] = None,
    count: int = 2,
    timeout: int = 2,
    duplicate_check: bool = False,
) -> tuple[bool, list[str]]:
    """Jalankan probe arping ke 1 IP target dan kembalikan (terdeteksi_aktif, list_mac_unik)."""
    if shutil.which("arping") is None:
        return False, []

    flavor = detect_arping_flavor()
    cmd = ["arping"]
    if flavor == "iputils":
        if duplicate_check:
            cmd.append("-D")
        cmd.extend(["-c", str(count), "-w", str(timeout)])
        if interface:
            cmd.extend(["-I", interface])
        cmd.append(ip)
    else:
        if duplicate_check:
            cmd.append("-d")
        cmd.extend(["-c", str(count), "-W", str(timeout)])
        if interface:
            cmd.extend(["-i", interface])
        cmd.append(ip)

    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=timeout + 4
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, []

    output = f"{res.stdout}\n{res.stderr}"
    macs = re.findall(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", output)
    unique_macs = list(dict.fromkeys(m.upper() for m in macs))

    if duplicate_check and flavor == "iputils":
        # Pada iputils arping -D: returncode 1 berarti ada reply (IP terpakai / duplicate)
        responded = res.returncode != 0 or len(unique_macs) > 0
    else:
        responded = res.returncode == 0 or len(unique_macs) > 0

    return responded, unique_macs


def run_ping(
    ip: str,
    count: int = 1,
    timeout_sec: int = 1,
    interface: Optional[str] = None,
) -> tuple[bool, Optional[float]]:
    """Jalankan ICMP ping dan kembalikan (sukses, rata-rata_latency_ms)."""
    if shutil.which("ping") is None:
        return False, None

    cmd = ["ping", "-n", "-c", str(count), "-W", str(timeout_sec)]
    if interface:
        cmd.extend(["-I", interface])
    cmd.append(ip)

    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(3, count * timeout_sec + 3),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, None

    if res.returncode != 0:
        return False, None

    times = [float(val) for val in re.findall(r"time=([0-9]+(?:\.[0-9]+)?)\s*ms", res.stdout)]
    if times:
        return True, round(sum(times) / len(times), 2)

    rtt_match = re.search(
        r"(?:rtt|round-trip)[^=]+=\s*[0-9.]+/([0-9.]+)/", res.stdout
    )
    if rtt_match:
        return True, round(float(rtt_match.group(1)), 2)

    return True, None
