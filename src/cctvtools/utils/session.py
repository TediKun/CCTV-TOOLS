"""Manajemen state sesi dan model data bersama antar modul."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import pwd
except ImportError:  # Windows tidak menyediakan modul pwd
    pwd = None  # type: ignore[assignment]


def resolve_real_user_home() -> tuple[Path, Optional[tuple[int, int]]]:
    """Kembalikan home directory user asli & (uid, gid) meski dijalankan via sudo."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if pwd is not None and sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            return Path(pw.pw_dir), (pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass
    return Path.home(), None


def apply_user_ownership(path: Path, owner: Optional[tuple[int, int]], mode: Optional[int] = None) -> None:
    """Sesuaikan kepemilikan file/direktori ke user asli dan atur izin file bila diminta."""
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    if owner is not None and hasattr(os, "chown"):
        try:
            os.chown(path, owner[0], owner[1])
        except OSError:
            pass


@dataclass
class PortRecord:
    """Representasi port dan layanan hasil pemindaian."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class HostRecord:
    """Representasi perangkat jaringan yang ditemukan."""

    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    is_cctv: bool = False
    device_hint: str = ""
    ports: list[PortRecord] = field(default_factory=list)
    onvif_xaddrs: str = ""
    source: str = ""

    @property
    def open_ports_str(self) -> str:
        """Format ringkas daftar port terbuka."""
        if not self.ports:
            return "-"
        return ", ".join(
            f"{p.port}/{p.protocol}" if p.protocol != "tcp" else str(p.port)
            for p in self.ports
            if p.state == "open"
        ) or "-"


@dataclass
class AddedIpRecord:
    """Catatan IP atau rute sementara yang ditambahkan oleh Modul 1."""

    interface: str
    ip_cidr: str
    gateway: Optional[str] = None


@dataclass
class InterfaceSnapshot:
    """Snapshot awal konfigurasi interface sebelum dimodifikasi Modul 1."""

    interface: str
    nm_managed: bool = False
    nm_connection: Optional[str] = None
    initial_cidrs: list[str] = field(default_factory=list)
    initial_state: str = "UNKNOWN"


@dataclass
class SessionReportSection:
    """Rekam hasil satu eksekusi modul untuk disusun ke laporan serah terima gabungan."""

    module_name: str
    title: str
    target: str
    timestamp: str
    summary_lines: list[str] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)


@dataclass
class SessionState:
    """Cache data hasil scan dan status konfigurasi sementara selama sesi aktif."""

    selected_interface: Optional[str] = None
    last_scan_subnet: Optional[str] = None
    last_alive_hosts: list[HostRecord] = field(default_factory=list)
    last_cctv_hosts: list[HostRecord] = field(default_factory=list)
    last_measured_bitrates_kbps: list[float] = field(default_factory=list)
    added_temp_ips: list[AddedIpRecord] = field(default_factory=list)
    interface_snapshots: dict[str, InterfaceSnapshot] = field(default_factory=dict)
    pinned_arp_entries: list[tuple[str, str, str]] = field(default_factory=list)
    active_lab_tc_ifaces: set[str] = field(default_factory=set)
    lab_nft_active: bool = False
    initial_ip_forward: Optional[str] = None
    report_sections: list[SessionReportSection] = field(default_factory=list)
    gemini_key_index: int = 0
    non_interactive: bool = False
    auto_export_fmt: Optional[str] = None

    def record_section(
        self,
        module_name: str,
        title: str,
        target: str,
        headers: list[str],
        rows: list[list[str]],
        summary_lines: Optional[list[str]] = None,
    ) -> None:
        """Simpan hasil modul ke rekap sesi agar dapat diekspor dalam laporan gabungan."""
        self.report_sections.append(
            SessionReportSection(
                module_name=module_name,
                title=title,
                target=target,
                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                summary_lines=list(summary_lines or []),
                headers=list(headers),
                rows=[list(r) for r in rows],
            )
        )

    def update_hosts(
        self,
        hosts: list[HostRecord],
        subnet: Optional[str] = None,
        cctv_only: bool = False,
    ) -> None:
        """Simpan hasil scan terakhir ke cache sesi dengan penggabungan per IP."""
        if subnet:
            self.last_scan_subnet = subnet

        if not cctv_only:
            merged: dict[str, HostRecord] = {h.ip: h for h in self.last_alive_hosts}
            for host in hosts:
                existing = merged.get(host.ip)
                merged[host.ip] = _merge_host(existing, host) if existing else host
            self.last_alive_hosts = sorted(merged.values(), key=_ip_key)

        cctv_candidates = [h for h in hosts if h.is_cctv or cctv_only]
        if cctv_candidates:
            merged_cctv: dict[str, HostRecord] = {h.ip: h for h in self.last_cctv_hosts}
            for host in cctv_candidates:
                existing = merged_cctv.get(host.ip)
                merged_cctv[host.ip] = _merge_host(existing, host) if existing else host
            self.last_cctv_hosts = sorted(merged_cctv.values(), key=_ip_key)


def _ip_key(host: HostRecord) -> tuple[int, ...]:
    """Kunci pengurutan numerik IPv4 untuk HostRecord."""
    try:
        return tuple(int(x) for x in host.ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def _merge_host(old: HostRecord, new: HostRecord) -> HostRecord:
    """Gabungkan metadata dua HostRecord untuk IP yang sama tanpa menghilangkan info."""
    return HostRecord(
        ip=new.ip,
        mac=new.mac or old.mac,
        vendor=new.vendor or old.vendor,
        hostname=new.hostname or old.hostname,
        is_cctv=new.is_cctv or old.is_cctv,
        device_hint=new.device_hint or old.device_hint,
        ports=new.ports or old.ports,
        onvif_xaddrs=new.onvif_xaddrs or old.onvif_xaddrs,
        source=new.source or old.source,
    )
