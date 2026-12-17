"""Utilitas jaringan, pengecekan dependensi Arch Linux, topologi, dan probe ARP/ICMP."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, Optional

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
    "traceroute": "traceroute",
    "iperf3": "iperf3",
    "nft": "nftables",
    "openssl": "openssl",
}

SYSTEM_OUI_CANDIDATE_PATHS: tuple[Path, ...] = (
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/share/hwdata/oui.txt"),
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/usr/share/arp-scan/ieee-oui.txt"),
)

# Fallback ringkas OUI perangkat consumer/jaringan umum saat file OUI sistem tidak tersedia.
COMMON_CONSUMER_OUI_PREFIXES: dict[str, str] = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU / KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "24:0A:C4": "Espressif (IoT/ESP32)",
    "30:AE:A4": "Espressif (IoT/ESP32)",
    "A4:CF:12": "Espressif (IoT/ESP32)",
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "28:6A:BA": "Apple",
    "00:1A:11": "Google",
    "54:60:09": "Google",
    "F4:F5:D8": "Google",
    "00:16:32": "Samsung",
    "34:23:BA": "Samsung",
    "8C:77:12": "Samsung",
    "64:B4:73": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "00:1E:58": "D-Link",
    "18:D6:C7": "TP-Link",
    "50:D4:F7": "TP-Link",
    "C0:25:E9": "TP-Link",
    "00:0C:42": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "00:27:22": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "00:15:5D": "Microsoft Hyper-V",
    "00:E0:4C": "Realtek",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel / Lenovo",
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


@lru_cache(maxsize=1)
def load_system_oui_prefixes() -> dict[str, str]:
    """Muat tabel OUI MAC->Vendor offline dari file sistem Arch Linux bila tersedia."""
    table: dict[str, str] = {}
    for candidate in SYSTEM_OUI_CANDIDATE_PATHS:
        if not candidate.is_file():
            continue
        try:
            content = candidate.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if "nmap-mac-prefixes" in candidate.name:
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or len(line) < 8:
                    continue
                hex_part, _, vendor = line.partition(" ")
                if len(hex_part) == 6:
                    try:
                        int(hex_part, 16)
                    except ValueError:
                        continue
                    prefix = f"{hex_part[0:2]}:{hex_part[2:4]}:{hex_part[4:6]}".upper()
                    vendor_clean = vendor.strip()
                    if vendor_clean:
                        table.setdefault(prefix, vendor_clean)
        else:
            for line in content.splitlines():
                m = re.match(r"^\s*([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", line)
                if m:
                    prefix = f"{m.group(1)}:{m.group(2)}:{m.group(3)}".upper()
                    vendor_clean = m.group(4).strip()
                    if vendor_clean:
                        table.setdefault(prefix, vendor_clean)
        if table:
            break
    return table


def normalize_mac(mac: str) -> str:
    """Normalisasi format MAC address menjadi AA:BB:CC:DD:EE:FF atau string kosong jika tidak valid."""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac.strip()).upper()
    if len(cleaned) != 12:
        return ""
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def lookup_oui_vendor(mac: str) -> str:
    """Cari nama vendor dari prefix 3-byte MAC address (CCTV prioritas + OUI sistem + fallback)."""
    if not mac:
        return ""
    cleaned = mac.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) < 3:
        return ""
    prefix = ":".join(parts[:3])
    if prefix in KNOWN_OUI_PREFIXES:
        return KNOWN_OUI_PREFIXES[prefix]
    sys_match = load_system_oui_prefixes().get(prefix)
    if sys_match:
        return sys_match
    return COMMON_CONSUMER_OUI_PREFIXES.get(prefix, "")


def guess_device_category(
    vendor: str = "",
    hostname: str = "",
    mdns_services: Optional[list[str]] = None,
    device_hint: str = "",
    ports: Optional[list[PortRecord]] = None,
) -> str:
    """Klasifikasikan kategori perangkat LAN secara ramah teknisi (CCTV, PC/Laptop, Mobile/IoT, dll.)."""
    is_cctv, _ = classify_cctv_device(
        vendor=vendor,
        device_hint=f"{hostname} {device_hint}".strip(),
        ports=ports,
    )
    if is_cctv:
        return "CCTV / NVR"

    svc_txt = " ".join(mdns_services or []).lower()
    combined = f"{vendor} {hostname} {device_hint} {svc_txt}".lower()

    if any(k in combined for k in ("_googlecast", "_airplay", "smarttv", "bravia", "webos", "roku", "chromecast")):
        return "Smart TV / Media"
    if any(k in combined for k in ("mikrotik", "ubiquiti", "cisco", "ruijie", "tp-link", "d-link", "asuswrt", "openwrt", "gateway", "router", "ap-")):
        return "Router / Switch / AP"
    if any(k in combined for k in ("apple", "iphone", "ipad", "_companion-link", "samsung", "xiaomi", "oppo", "vivo", "realme", "android")):
        return "Mobile / Apple"
    if any(k in combined for k in ("espressif", "tuya", "shelly", "sonoff", "_homekit", "iot", "raspberry")):
        return "IoT / Embedded"
    if any(k in combined for k in ("_workstation", "_smb", "desktop", "laptop", "pc-", "intel", "realtek", "lenovo", "dell", "hewlett", "hp ", "vmware", "virtualbox")):
        return "PC / Laptop / VM"
    return "Perangkat LAN"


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
    explicit_name: Optional[str] = None,
) -> Optional[InterfaceInfo]:
    """Tampilkan daftar interface yang tersedia dan biarkan pengguna memilih."""
    topo = topo or get_network_topology()
    candidates = topo.interfaces if allow_down else [i for i in topo.interfaces if i.is_up]
    if not candidates:
        candidates = topo.interfaces

    if not candidates:
        show_error("Tidak ada interface jaringan non-loopback yang terdeteksi.")
        return None

    if explicit_name and explicit_name != "__AUTO__":
        for iface in topo.interfaces:
            if iface.name == explicit_name:
                session.selected_interface = iface.name
                return iface
        show_error(f"Interface '{explicit_name}' tidak ditemukan.")
        return None

    # Urutkan agar interface kabel UP / pilihan sesi berada di atas
    def sort_score(iface: InterfaceInfo) -> tuple[int, int, int, str]:
        sticky = 0 if iface.name == session.selected_interface else 1
        up_score = 0 if iface.is_up else 1
        wired_score = 0 if (prefer_wired and not iface.is_wireless) else 1
        return (sticky, up_score, wired_score, iface.name)

    candidates = sorted(candidates, key=sort_score)
    if len(candidates) == 1 or session.non_interactive or explicit_name == "__AUTO__":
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


def resolve_subnet_target(
    raw_cidr: str,
    topo: Optional[TopologyInfo] = None,
) -> tuple[str, bool, Optional[str]]:
    """Validasi CIDR dan deteksi apakah subnet terhubung lokal ke salah satu interface."""
    topo = topo or get_network_topology()
    net = ipaddress.IPv4Network(raw_cidr, strict=False)
    net_str = str(net)
    for iface in topo.interfaces:
        for cidr in iface.ipv4_cidrs:
            if str(ipaddress.IPv4Interface(cidr).network) == net_str:
                return net_str, True, iface.name
    return net_str, False, None


def select_subnet_target(
    session: SessionState,
    topo: Optional[TopologyInfo] = None,
    explicit_cidr: Optional[str] = None,
) -> tuple[str, bool, Optional[str]]:
    """Pilih subnet lokal dari interface aktif atau input manual CIDR (lintas VLAN).

    Mengembalikan (subnet_cidr, is_local_subnet, matching_interface_name).
    """
    topo = topo or get_network_topology()
    if explicit_cidr:
        return resolve_subnet_target(explicit_cidr, topo=topo)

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

    if session.non_interactive and menu_rows:
        net_str, _, is_local, ifname = menu_rows[0]
        return net_str, is_local, ifname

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


def read_arp_neighbors(interface: Optional[str] = None) -> list[dict[str, str]]:
    """Baca tabel neighbor ARP kernel via 'ip -j neigh show' (fallback teks jika perlu)."""
    if shutil.which("ip") is None:
        return []
    cmd = ["ip", "-j", "neigh", "show"]
    if interface:
        cmd.extend(["dev", interface])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=4)
        if res.returncode == 0 and res.stdout.strip().startswith("["):
            data = json.loads(res.stdout)
            entries: list[dict[str, str]] = []
            for item in data:
                ip = str(item.get("dst", "")).strip()
                lladdr = normalize_mac(str(item.get("lladdr", "")))
                state_raw = item.get("state") or []
                state = ",".join(str(s) for s in state_raw) if isinstance(state_raw, list) else str(state_raw)
                dev = str(item.get("dev", interface or "")).strip()
                if ip and "." in ip:
                    entries.append({"ip": ip, "mac": lladdr, "state": state, "dev": dev})
            return entries
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return []


def build_nbstat_query(tx_id: int = 0x8201) -> bytes:
    """Bangun paket query NetBIOS Name Service NBSTAT (UDP port 137) wildcard '*'."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    # '*' + 15 null byte dalam encoding Half-ASCII (CK + 30*'A')
    qname = b"\x20CK" + (b"A" * 30) + b"\x00"
    question = qname + struct.pack("!HH", 0x0021, 0x0001)
    return header + question


def _skip_dns_name(buf: bytes, offset: int) -> int:
    """Lewati nama DNS terkompresi dengan perlindungan loop."""
    visited: set[int] = set()
    n = len(buf)
    pos = offset
    while pos < n:
        if pos in visited:
            return n
        visited.add(pos)
        ln = buf[pos]
        if ln == 0:
            return pos + 1
        if (ln & 0xC0) == 0xC0:
            return min(pos + 2, n)
        pos += 1 + ln
    return n


def read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Dekode nama domain DNS (termasuk pointer kompresi) dan kembalikan (nama, offset_akhir)."""
    labels: list[str] = []
    pos = offset
    end_pos: Optional[int] = None
    visited: set[int] = set()
    n = len(buf)

    while pos < n and len(visited) < 64:
        if pos in visited:
            break
        visited.add(pos)
        ln = buf[pos]
        if ln == 0:
            if end_pos is None:
                end_pos = pos + 1
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 1 >= n:
                break
            ptr = ((ln & 0x3F) << 8) | buf[pos + 1]
            if end_pos is None:
                end_pos = pos + 2
            pos = ptr
            continue
        pos += 1
        label = buf[pos : pos + ln].decode("utf-8", errors="ignore")
        labels.append(label)
        pos += ln

    return ".".join(labels), (end_pos if end_pos is not None else min(pos, n))


def parse_nbstat_response(packet: bytes) -> Optional[dict[str, str]]:
    """Parse balasan NetBIOS NBSTAT (UDP/137) menjadi hostname, workgroup, dan MAC."""
    if len(packet) < 12:
        return None
    _, flags, qdcount, ancount, _, _ = struct.unpack_from("!HHHHHH", packet, 0)
    if (flags & 0x8000) == 0 or ancount < 1:
        return None

    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(packet, pos)
        pos += 4
        if pos > len(packet):
            return None

    for _ in range(ancount):
        pos = _skip_dns_name(packet, pos)
        if pos + 10 > len(packet):
            return None
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        rdata = packet[pos : pos + rdlen]
        pos += rdlen
        if rtype == 0x0021 and len(rdata) >= 1:
            num_names = rdata[0]
            cursor = 1
            hostname = ""
            workgroup = ""
            for _ in range(num_names):
                if cursor + 18 > len(rdata):
                    break
                raw_name = rdata[cursor : cursor + 15].decode("ascii", errors="ignore").strip()
                suffix = rdata[cursor + 15]
                nflags = struct.unpack_from("!H", rdata, cursor + 16)[0]
                cursor += 18
                is_group = bool(nflags & 0x8000)
                if raw_name and not raw_name.startswith("__"):
                    if not is_group and suffix in (0x00, 0x20) and not hostname:
                        hostname = raw_name
                    elif is_group and suffix in (0x00, 0x1E) and not workgroup:
                        workgroup = raw_name
            mac = ""
            if cursor + 6 <= len(rdata):
                mac_cand = ":".join(f"{b:02X}" for b in rdata[cursor : cursor + 6])
                if mac_cand != "00:00:00:00:00:00":
                    mac = mac_cand
            if hostname or workgroup or mac:
                return {"hostname": hostname, "workgroup": workgroup, "mac": mac}
    return None


def query_netbios_name(ip: str, timeout: float = 0.6) -> Optional[dict[str, str]]:
    """Kirim query unicast NetBIOS NBSTAT (UDP/137) ke 1 IP target."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_nbstat_query(), (ip, 137))
        data, _ = sock.recvfrom(1024)
        return parse_nbstat_response(data)
    except OSError:
        return None
    finally:
        sock.close()


def _encode_dns_name(name: str) -> bytes:
    """Encode nama domain DNS menjadi wire-format label-length."""
    out = bytearray()
    for part in name.strip(".").split("."):
        encoded = part.encode("utf-8", errors="ignore")[:63]
        if encoded:
            out.append(len(encoded))
            out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_mdns_query(
    names: list[str],
    qtype: int = 12,
    tx_id: int = 0,
    unicast_response: bool = True,
    flags: int = 0x0000,
) -> bytes:
    """Bangun paket query DNS/mDNS (default PTR=12 untuk UDP port 5353, bit QU=0x8001)."""
    qclass = 0x8001 if unicast_response else 0x0001
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, flags & 0xFFFF, len(names), 0, 0, 0)
    body = bytearray()
    for name in names:
        body.extend(_encode_dns_name(name))
        body.extend(struct.pack("!HH", qtype, qclass))
    return header + bytes(body)


def resolve_local_ptr(
    ip: str,
    timeout: float = 0.4,
    hosts_path: str = "/etc/hosts",
    resolv_path: str = "/etc/resolv.conf",
) -> str:
    """Resolve PTR DNS lokal secara thread-safe (/etc/hosts lalu query UDP port 53)."""
    clean_ip = ip.strip()
    parts = clean_ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return ""

    try:
        with open(hosts_path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                raw = line.split("#", 1)[0].strip()
                if not raw:
                    continue
                tokens = raw.split()
                if len(tokens) >= 2 and tokens[0] == clean_ip:
                    return tokens[1].strip(".")
    except OSError:
        pass

    nameservers: list[str] = []
    try:
        with open(resolv_path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                raw = line.split("#", 1)[0].strip()
                tokens = raw.split()
                if len(tokens) >= 2 and tokens[0].lower() == "nameserver":
                    ns = tokens[1]
                    if ns not in nameservers:
                        nameservers.append(ns)
    except OSError:
        return ""

    if not nameservers:
        return ""

    ptr_name = ".".join(reversed(parts)) + ".in-addr.arpa"
    tx_id = (sum(int(p) << (8 * i) for i, p in enumerate(parts)) ^ 0x5A5A) & 0xFFFF
    pkt = build_mdns_query(
        [ptr_name],
        qtype=12,
        tx_id=tx_id,
        unicast_response=False,
        flags=0x0100,
    )

    for ns in nameservers[:2]:
        family = socket.AF_INET6 if ":" in ns else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(pkt, (ns, 53))
            resp, _ = sock.recvfrom(2048)
            if len(resp) < 12:
                continue
            rx_id = struct.unpack_from("!H", resp, 0)[0]
            if rx_id != tx_id:
                continue
            parsed = parse_dns_response_packet(resp)
            if parsed["PTR"]:
                target = parsed["PTR"][0].get("target", "").strip(".")
                if target:
                    return target
        except OSError:
            continue
        finally:
            sock.close()
    return ""


def parse_dns_response_packet(packet: bytes) -> dict[str, list[dict[str, str]]]:
    """Ekstrak record A, PTR, SRV, dan TXT dari paket DNS/mDNS wire-format."""
    result: dict[str, list[dict[str, str]]] = {"A": [], "PTR": [], "SRV": [], "TXT": []}
    if len(packet) < 12:
        return result
    _, _, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", packet, 0)

    pos = 12
    for _ in range(qdcount):
        pos = _skip_dns_name(packet, pos)
        pos += 4
        if pos > len(packet):
            return result

    total_rr = ancount + nscount + arcount
    for _ in range(total_rr):
        if pos >= len(packet):
            break
        rr_name, pos = read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        if pos + rdlen > len(packet):
            break
        rdata_start = pos
        rdata = packet[pos : pos + rdlen]
        pos += rdlen

        if rtype == 1 and rdlen == 4:
            ip_str = ".".join(str(b) for b in rdata)
            result["A"].append({"name": rr_name, "ip": ip_str})
        elif rtype == 12:
            target, _ = read_dns_name(packet, rdata_start)
            result["PTR"].append({"name": rr_name, "target": target})
        elif rtype == 33 and rdlen >= 6:
            port = struct.unpack_from("!H", rdata, 4)[0]
            target, _ = read_dns_name(packet, rdata_start + 6)
            result["SRV"].append({"name": rr_name, "port": str(port), "target": target})
        elif rtype == 16 and rdlen >= 1:
            txt_parts: list[str] = []
            c = 0
            while c < len(rdata):
                ln = rdata[c]
                c += 1
                if c + ln > len(rdata):
                    break
                txt_parts.append(rdata[c : c + ln].decode("utf-8", errors="ignore"))
                c += ln
            if txt_parts:
                result["TXT"].append({"name": rr_name, "txt": ", ".join(txt_parts)})
    return result


def start_scapy_sniffer(
    sniffer_cls: Callable[..., object],
    iface_name: str,
    prn: Callable[[object], None],
    bpf_filter: Optional[str] = "arp",
) -> object:
    """Mulai Scapy AsyncSniffer dengan fallback otomatis tanpa BPF filter bila compile BPF gagal."""
    attempts: list[Optional[str]] = [bpf_filter, None] if bpf_filter else [None]
    last_exc: Optional[Exception] = None
    for current_filter in attempts:
        sniffer: object = None
        try:
            kwargs: dict[str, object] = {"iface": iface_name, "prn": prn, "store": False}
            if current_filter:
                kwargs["filter"] = current_filter
            sniffer = sniffer_cls(**kwargs)
            sniffer.start()  # type: ignore[attr-defined]
            return sniffer
        except Exception as exc:
            last_exc = exc
            if sniffer is not None and getattr(sniffer, "running", False):
                try:
                    sniffer.stop()  # type: ignore[attr-defined]
                except Exception:
                    pass
    assert last_exc is not None
    raise last_exc
