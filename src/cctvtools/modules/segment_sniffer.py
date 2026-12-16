"""Modul 1: Blind Segment Sniffer, Preset IP Pabrik, Auto-Sync IP Aman, dan Restore 1 Klik."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import (
    choose_interface,
    get_network_topology,
    require_binaries,
    run_arping,
)
from cctvtools.utils.session import AddedIpRecord, InterfaceSnapshot, SessionState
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

FACTORY_IP_PRESETS: list[tuple[str, str]] = [
    ("192.168.1.250/24", "Default Hikvision / Dahua / Uniview (192.168.1.x)"),
    ("192.168.0.250/24", "Default Generic / TP-Link / Router (192.168.0.x)"),
    ("192.0.0.128/24", "Default Hikvision Lawas / Mode Recovery (192.0.0.x)"),
]


@dataclass
class LldpInfo:
    """Hasil dekode TLV LLDP / LLDP-MED dari switch jaringan."""

    system_name: str = ""
    port_id: str = ""
    pvid_vlan: Optional[int] = None
    poe_watts: Optional[float] = None
    poe_detail: str = ""
    mgmt_ip: str = ""

    def format_summary(self) -> str:
        """Format ringkasan satu baris untuk tampilan terminal."""
        parts: list[str] = []
        if self.system_name:
            parts.append(f"Switch={self.system_name}")
        if self.port_id:
            parts.append(f"Port={self.port_id}")
        if self.pvid_vlan is not None:
            parts.append(f"VLAN PVID={self.pvid_vlan}")
        if self.poe_watts is not None:
            parts.append(f"PoE={self.poe_watts:.1f}W")
        elif self.poe_detail:
            parts.append(f"PoE={self.poe_detail}")
        if self.mgmt_ip:
            parts.append(f"MgmtIP={self.mgmt_ip}")
        return " | ".join(parts)


@dataclass
class DetectedSegment:
    """Ringkasan segmen jaringan yang terdeteksi dari sniffing pasif Layer 2."""

    cidr: str
    hosts: set[str] = field(default_factory=set)
    arp_targets: Counter[str] = field(default_factory=Counter)
    dhcp_routers: Counter[str] = field(default_factory=Counter)
    sources: set[str] = field(default_factory=set)
    vlan_notes: set[str] = field(default_factory=set)

    @property
    def predicted_gateway(self) -> str:
        """Prediksi alamat gateway dari opsi DHCP Router atau target ARP terbanyak."""
        if self.dhcp_routers:
            return self.dhcp_routers.most_common(1)[0][0]
        if self.arp_targets:
            return self.arp_targets.most_common(1)[0][0]
        return "-"


def parse_lldp_tlvs(payload: bytes) -> LldpInfo:
    """Dekode TLV LLDP standar & LLDP-MED (PVID VLAN & alokasi daya PoE) dari payload Ethernet."""
    info = LldpInfo()
    idx = 0
    n = len(payload)

    while idx + 2 <= n:
        header = int.from_bytes(payload[idx : idx + 2], "big")
        tlv_type = (header >> 9) & 0x7F
        tlv_len = header & 0x1FF
        idx += 2
        if tlv_type == 0:
            break
        if idx + tlv_len > n:
            break
        val = payload[idx : idx + tlv_len]
        idx += tlv_len

        if tlv_type == 2 and tlv_len >= 2:
            # Port ID (byte 0 subtype)
            sub = val[0]
            raw_id = val[1:]
            if sub in (3,) and len(raw_id) == 6:
                info.port_id = ":".join(f"{b:02X}" for b in raw_id)
            else:
                info.port_id = _safe_ascii(raw_id)
        elif tlv_type == 5:
            info.system_name = _safe_ascii(val)
        elif tlv_type == 8 and tlv_len >= 7:
            # Management Address: [addr_len][addr_subtype][addr...]
            addr_len = val[0]
            if addr_len >= 5 and len(val) >= 1 + addr_len and val[1] == 1:
                info.mgmt_ip = ".".join(str(b) for b in val[2:6])
        elif tlv_type == 127 and tlv_len >= 4:
            oui = val[:3]
            subtype = val[3]
            body = val[4:]
            # IEEE 802.1 OUI (00:80:C2) subtype 1 = Port VLAN ID (2 byte)
            if oui == b"\x00\x80\xc2" and subtype == 1 and len(body) >= 2:
                info.pvid_vlan = int.from_bytes(body[:2], "big")
            # TIA LLDP-MED OUI (00:12:BB) subtype 4 = Extended Power-via-MDI (3 byte)
            elif oui == b"\x00\x12\xbb" and subtype == 4 and len(body) >= 3:
                power_tenths = int.from_bytes(body[1:3], "big") & 0x0FFF
                info.poe_watts = round(power_tenths * 0.1, 1)
            # IEEE 802.3 OUI (00:12:0F) subtype 2 = Power via MDI
            elif oui == b"\x00\x12\x0f" and subtype == 2 and len(body) >= 1:
                cap = body[0]
                role = "PSE" if (cap & 0x02) else "PD"
                mdi_on = "Aktif" if (cap & 0x04) else "Mati"
                info.poe_detail = f"{role} ({mdi_on})"
                if len(body) >= 8:
                    # 802.3at extension: PSE allocated power (bytes 5..6) in 0.1W
                    pse_alloc = int.from_bytes(body[5:7], "big")
                    if 0 < pse_alloc <= 1000:
                        info.poe_watts = round(pse_alloc * 0.1, 1)

    return info


def _safe_ascii(data: bytes) -> str:
    """Ambil string ASCII bersih dari byte TLV."""
    return data.decode("utf-8", errors="ignore").replace("\x00", "").strip()


def run_module(session: SessionState) -> None:
    """Entry point Modul 1: Blind Segment Sniffer, Preset Pabrik & Auto-Sync IP."""
    show_module_header(
        "Modul 1: Blind Segment Sniffer & Auto-Sync IP",
        "Sniffing pasif L2 (ARP/DHCP/mDNS/ONVIF/LLDP-MED), Preset Pabrik, Auto-Sync & Restore",
    )
    if not require_binaries("ip", "arping"):
        return

    while True:
        _show_temp_ip_status(session)
        menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        menu.add_row("[cyan][1][/cyan]", "Mulai Blind Segment Sniffer & Auto-Sync IP")
        menu.add_row("[cyan][2][/cyan]", "Quick Preset IP Segmen Pabrik (Hikvision/Dahua/Generic)")
        menu.add_row("[cyan][3][/cyan]", "Tambah IP Alias Manual di Segmen Tertentu (tanpa sniff)")
        menu.add_row("[cyan][4][/cyan]", "Restore 1 Klik (Hapus IP sementara & kembalikan NetworkManager/DHCP)")
        menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
        console.print(menu)

        choice = prompt_int("Pilih aksi Modul 1", 0, 4, default=1)
        if choice == 0:
            return
        if choice == 1:
            _run_sniff_and_sync_flow(session)
        elif choice == 2:
            _run_factory_preset_flow(session)
        elif choice == 3:
            _run_manual_alias_flow(session)
        elif choice == 4:
            _run_restore_flow(session)


def _show_temp_ip_status(session: SessionState) -> None:
    """Tampilkan ringkasan IP sementara yang sedang aktif di sesi ini."""
    if not session.added_temp_ips:
        return
    items = ", ".join(f"{rec.ip_cidr} ({rec.interface})" for rec in session.added_temp_ips)
    console.print(f"[yellow]IP sementara aktif dari cctvtools:[/yellow] [bold]{items}[/bold]\n")


def _capture_snapshot(iface_name: str, session: SessionState) -> InterfaceSnapshot:
    """Simpan snapshot konfigurasi awal interface sebelum diubah (idempoten per sesi)."""
    if iface_name in session.interface_snapshots:
        return session.interface_snapshots[iface_name]

    topo = get_network_topology()
    iface_info = topo.get_interface(iface_name)
    initial_cidrs = list(iface_info.ipv4_cidrs) if iface_info else []
    initial_state = iface_info.operstate if iface_info else "UNKNOWN"

    nm_managed = False
    nm_conn: Optional[str] = None
    if shutil.which("nmcli") is not None:
        try:
            res = subprocess.run(
                ["nmcli", "-t", "-f", "GENERAL.STATE,GENERAL.CONNECTION", "device", "show", iface_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=4,
            )
            if res.returncode == 0:
                lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
                for ln in lines:
                    if ln.startswith("GENERAL.STATE:") and "unmanaged" not in ln.lower():
                        nm_managed = True
                    elif ln.startswith("GENERAL.CONNECTION:"):
                        val = ln.split(":", 1)[1].strip()
                        if val and val != "--":
                            nm_conn = val
                            nm_managed = True
        except (OSError, subprocess.TimeoutExpired):
            pass

    snap = InterfaceSnapshot(
        interface=iface_name,
        nm_managed=nm_managed,
        nm_connection=nm_conn,
        initial_cidrs=initial_cidrs,
        initial_state=initial_state,
    )
    session.interface_snapshots[iface_name] = snap
    return snap


def _ensure_interface_admin_up(iface_name: str) -> None:
    """Pastikan interface dalam status administratif UP agar sniffing Layer 2 berjalan."""
    try:
        subprocess.run(
            ["ip", "link", "set", "dev", iface_name, "up"],
            capture_output=True,
            text=True,
            check=False,
            timeout=4,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_factory_preset_flow(session: SessionState) -> None:
    """Suntikkan IP alias segmen default pabrik umum untuk bench-test kamera baru."""
    iface = choose_interface(session, allow_down=True, prefer_wired=True)
    if iface is None:
        return
    _capture_snapshot(iface.name, session)
    _ensure_interface_admin_up(iface.name)

    table = Table(title="Preset IP Segmen Pabrik Kamera", box=box.ROUNDED)
    table.add_column("No", style="cyan", justify="right")
    table.add_column("IP Alias", style="bold green")
    table.add_column("Keterangan")
    for idx, (cidr, desc) in enumerate(FACTORY_IP_PRESETS, start=1):
        table.add_row(str(idx), cidr, desc)
    all_idx = len(FACTORY_IP_PRESETS) + 1
    table.add_row(str(all_idx), "Semua Preset Sekaligus", "Tambahkan semua segmen di atas (Multi-IP)")
    console.print(table)

    choice = prompt_int("Pilih preset", 1, all_idx, default=1)
    selected = FACTORY_IP_PRESETS if choice == all_idx else [FACTORY_IP_PRESETS[choice - 1]]

    topo = get_network_topology()
    iface_info = topo.get_interface(iface.name)
    existing_ips = {c.split("/", 1)[0] for c in (iface_info.ipv4_cidrs if iface_info else [])}

    for ip_cidr, desc in selected:
        ip_only, prefix = ip_cidr.split("/", 1)
        if ip_only in existing_ips:
            console.print(f"[dim]Melewati {ip_cidr} ({desc}) — sudah terpasang di {iface.name}.[/dim]")
            continue

        if not _is_ip_free_arp(ip_only, iface.name):
            show_warning(f"IP preset {ip_only} sedang dipakai perangkat lain! Mencari kandidat aman di segmen yang sama...")
            net = ipaddress.IPv4Network(ip_cidr, strict=False)
            _auto_sync_segment(iface.name, str(net), None, {ip_only}, session)
            continue

        res = subprocess.run(
            ["ip", "addr", "add", ip_cidr, "dev", iface.name],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if res.returncode == 0:
            existing_ips.add(ip_only)
            session.added_temp_ips.append(AddedIpRecord(interface=iface.name, ip_cidr=ip_cidr))
            console.print(f"[green]+ Ditambahkan:[/green] [bold]{ip_cidr}[/bold] ({desc})")
        else:
            show_warning(f"Gagal menambahkan {ip_cidr}: {res.stderr.strip()}")


def _run_sniff_and_sync_flow(session: SessionState) -> None:
    """Alur lengkap passive sniffing -> pilih segmen -> Auto-Sync IP aman -> multi-IP."""
    iface = choose_interface(session, allow_down=True, prefer_wired=True)
    if iface is None:
        return

    _capture_snapshot(iface.name, session)
    _ensure_interface_admin_up(iface.name)

    duration = prompt_int("Durasi passive sniffing (detik)", 5, 60, default=12)

    segments, lldp_hints = _sniff_layer2_segments(iface.name, duration)

    if lldp_hints:
        console.print("\n[bold cyan]Info LLDP / LLDP-MED / CDP Terdeteksi:[/bold cyan]")
        for hint in lldp_hints:
            console.print(f"  • {hint}")

    if not segments:
        show_warning(
            "Tidak ada paket broadcast/ARP/DHCP/ONVIF yang tertangkap selama durasi sniffing.\n"
            "Pastikan kabel terhubung ke switch aktif atau coba tambah durasi / input segmen manual."
        )
        if prompt_confirm("Ingin memasukkan segmen target secara manual untuk Auto-Sync?", default=True):
            _manual_sync_loop(iface.name, session)
        return

    laptop_nets = {
        str(ipaddress.IPv4Interface(cidr).network) for cidr in iface.ipv4_cidrs
    }
    ordered_segments = sorted(
        segments.values(),
        key=lambda seg: (
            0 if seg.cidr in laptop_nets else 1,
            -len(seg.hosts),
            seg.cidr,
        ),
    )

    table = Table(title=f"Segmen Terdeteksi di {iface.name}", box=box.ROUNDED)
    table.add_column("No", style="cyan", justify="right")
    table.add_column("Segmen CIDR", style="bold green")
    table.add_column("Host Terpantau", justify="right")
    table.add_column("Prediksi Gateway", style="yellow")
    table.add_column("Protokol Terdeteksi")
    table.add_column("Keterangan")

    export_rows: list[list[str]] = []
    for idx, seg in enumerate(ordered_segments, start=1):
        note = "Satu segmen dengan IP interface ini" if seg.cidr in laptop_nets else "Segmen baru / terdeteksi"
        if seg.vlan_notes:
            note += f" ({', '.join(sorted(seg.vlan_notes))})"
        hosts_count = str(len(seg.hosts))
        gw = seg.predicted_gateway
        protos = ", ".join(sorted(seg.sources)) or "-"
        table.add_row(str(idx), seg.cidr, hosts_count, gw, protos, note)
        export_rows.append([seg.cidr, hosts_count, gw, protos, note])

    console.print()
    console.print(table)

    while True:
        console.print(
            f"\nPilih nomor segmen [cyan]1–{len(ordered_segments)}[/cyan] untuk Auto-Sync IP, "
            f"[cyan]{len(ordered_segments) + 1}[/cyan] input CIDR manual, atau [cyan]0[/cyan] selesai:"
        )
        pick = prompt_int("Pilihan segmen", 0, len(ordered_segments) + 1, default=1)
        if pick == 0:
            break
        if pick <= len(ordered_segments):
            chosen_seg = ordered_segments[pick - 1]
            _auto_sync_segment(
                iface_name=iface.name,
                subnet_cidr=chosen_seg.cidr,
                predicted_gw=None if chosen_seg.predicted_gateway == "-" else chosen_seg.predicted_gateway,
                known_used_ips=chosen_seg.hosts,
                session=session,
            )
        else:
            _manual_sync_loop(iface.name, session)

        if not prompt_confirm("Ingin menambah IP segmen lain (Multi-IP Alias) di port ini?", default=False):
            break

    export_report(
        module_name="segment_sniffer",
        target=iface.name,
        headers=["Segmen_CIDR", "Jumlah_Host", "Prediksi_Gateway", "Protokol", "Keterangan"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface.name}",
            f"Durasi Sniffing: {duration} detik",
            f"Total Segmen Terdeteksi: {len(ordered_segments)}",
            f"IP Sementara Ditambahkan: {', '.join(r.ip_cidr for r in session.added_temp_ips) or 'Tidak ada'}",
        ],
        title="Hasil Blind Segment Sniffer",
        session=session,
    )


def _sniff_layer2_segments(
    iface_name: str,
    duration: int,
) -> tuple[dict[str, DetectedSegment], list[str]]:
    """Lakukan sniffing pasif paket Layer 2 menggunakan scapy AsyncSniffer."""
    try:
        from scapy.all import ARP, BOOTP, DHCP, IP, UDP, AsyncSniffer, Ether  # type: ignore
    except ImportError:
        show_error("Library Python 'scapy' belum terpasang. Instal via requirements.txt / pip.")
        return {}, []

    segments: dict[str, DetectedSegment] = {}
    dhcp_masks: dict[str, str] = {}
    raw_observations: list[tuple[str, str, Optional[str], str]] = []
    lldp_hints: list[str] = []
    packet_counter = 0

    def record_observation(
        src_ip: str,
        proto: str,
        target_gw: Optional[str] = None,
        dhcp_router: Optional[str] = None,
        mask: Optional[str] = None,
    ) -> None:
        if not _is_usable_unicast_ipv4(src_ip):
            return
        if mask:
            try:
                net = ipaddress.IPv4Network(f"{src_ip}/{mask}", strict=False)
                dhcp_masks[src_ip] = str(net)
            except ValueError:
                pass
        raw_observations.append((src_ip, proto, target_gw or dhcp_router, "dhcp_router" if dhcp_router else "arp"))

    def handle_packet(pkt: object) -> None:
        nonlocal packet_counter
        packet_counter += 1

        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            dst_mac = str(getattr(eth, "dst", "")).lower()
            eth_type = getattr(eth, "type", 0)
            if eth_type == 0x88CC:
                lldp_info = parse_lldp_tlvs(bytes(eth.payload))
                hint = lldp_info.format_summary()
                if hint:
                    hint = f"LLDP: {hint}"
                else:
                    hint = _extract_printable_hint(bytes(eth.payload), "LLDP")
                if hint and hint not in lldp_hints:
                    lldp_hints.append(hint)
            elif dst_mac == "01:00:0c:cc:cc:cc":
                hint = _extract_printable_hint(bytes(eth.payload), "CDP")
                if hint and hint not in lldp_hints:
                    lldp_hints.append(hint)

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            psrc = str(arp.psrc)
            pdst = str(arp.pdst)
            target_gw = pdst if int(getattr(arp, "op", 0)) == 1 and _is_usable_unicast_ipv4(pdst) else None
            record_observation(psrc, "ARP", target_gw=target_gw)
            if not _is_usable_unicast_ipv4(psrc) and _is_usable_unicast_ipv4(pdst):
                record_observation(pdst, "ARP")

        if pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
            bootp = pkt[BOOTP]
            yiaddr = str(getattr(bootp, "yiaddr", "0.0.0.0"))
            siaddr = str(getattr(bootp, "siaddr", "0.0.0.0"))
            mask_opt: Optional[str] = None
            router_opt: Optional[str] = None
            server_opt: Optional[str] = None
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and len(opt) >= 2:
                    k, v = opt[0], opt[1]
                    if k == "subnet_mask":
                        mask_opt = _coerce_ip_opt(v)
                    elif k == "router":
                        router_opt = _coerce_ip_opt(v)
                    elif k == "server_id":
                        server_opt = _coerce_ip_opt(v)
            for candidate_ip in (yiaddr, server_opt or "", siaddr):
                if _is_usable_unicast_ipv4(candidate_ip):
                    record_observation(
                        candidate_ip,
                        "DHCP",
                        dhcp_router=router_opt if _is_usable_unicast_ipv4(router_opt or "") else None,
                        mask=mask_opt,
                    )

        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            proto_name = ""
            if pkt.haslayer(UDP):
                dport = int(pkt[UDP].dport)
                if dport == 5353 or dst_ip == "224.0.0.251":
                    proto_name = "mDNS"
                elif dport == 3702 or dst_ip == "239.255.255.250":
                    proto_name = "ONVIF/WSD"
                elif dport in (67, 68):
                    proto_name = "DHCP"
                elif dport == 1900:
                    proto_name = "SSDP/UPnP"
                elif dst_ip.endswith(".255") or dst_ip == "255.255.255.255":
                    proto_name = "Broadcast"
            if proto_name:
                record_observation(src_ip, proto_name)

    sniffer = AsyncSniffer(iface=iface_name, prn=handle_packet, store=False)
    try:
        sniffer.start()
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Sniffing paket Layer 2 pada {task.fields[iface]}..."),
            TimeElapsedColumn(),
            TextColumn("([green]{task.fields[pkts]} paket[/green])"),
            console=console,
        ) as progress:
            task = progress.add_task("sniff", total=duration, iface=iface_name, pkts=0)
            for _ in range(duration):
                time.sleep(1)
                progress.update(task, advance=1, pkts=packet_counter)
    except Exception as exc:
        show_error(f"Gagal memulai passive sniffer di {iface_name}: {exc}")
        return {}, []
    finally:
        if getattr(sniffer, "running", False):
            try:
                sniffer.stop()
            except Exception:
                pass

    for src_ip, proto, gw_candidate, gw_kind in raw_observations:
        cidr = dhcp_masks.get(src_ip)
        if not cidr:
            ip_obj = ipaddress.IPv4Address(src_ip)
            for known_net_str in dhcp_masks.values():
                if ip_obj in ipaddress.IPv4Network(known_net_str, strict=False):
                    cidr = known_net_str
                    break
        if not cidr:
            cidr = str(ipaddress.IPv4Network(f"{src_ip}/24", strict=False))

        seg = segments.setdefault(cidr, DetectedSegment(cidr=cidr))
        seg.hosts.add(src_ip)
        seg.sources.add(proto)

        if gw_candidate and _is_usable_unicast_ipv4(gw_candidate):
            net_obj = ipaddress.IPv4Network(cidr, strict=False)
            if ipaddress.IPv4Address(gw_candidate) in net_obj:
                if gw_kind == "dhcp_router":
                    seg.dhcp_routers[gw_candidate] += 1
                else:
                    seg.arp_targets[gw_candidate] += 1

    return segments, lldp_hints


def _coerce_ip_opt(val: object) -> Optional[str]:
    """Konversi nilai opsi DHCP Scapy (str/bytes/list/tuple) menjadi string IPv4."""
    if isinstance(val, (list, tuple)) and val:
        val = val[0]
    if isinstance(val, bytes) and len(val) == 4:
        return ".".join(str(b) for b in val)
    if isinstance(val, str):
        return val.strip()
    return None


def _is_usable_unicast_ipv4(ip_str: str) -> bool:
    """Pastikan string adalah IPv4 unicast non-0.0.0.0 dan non-link-local/multicast."""
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local:
        return False
    if ip_str == "255.255.255.255":
        return False
    return True


def _extract_printable_hint(payload: bytes, proto_label: str) -> str:
    """Ambil teks terbaca dari frame LLDP/CDP untuk petunjuk switch/VLAN."""
    tokens = re.findall(rb"[A-Za-z0-9._:/-]{4,40}", payload)
    cleaned = [t.decode("ascii", errors="ignore") for t in tokens[:5]]
    if not cleaned:
        return ""
    return f"{proto_label}: {' | '.join(cleaned)}"


def _manual_sync_loop(iface_name: str, session: SessionState) -> None:
    """Minta CIDR manual lalu jalankan Auto-Sync IP aman."""
    while True:
        raw = prompt_text("Masukkan CIDR segmen target (contoh: 192.168.1.0/24)")
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
        except ValueError:
            console.print("[red]Format CIDR tidak valid.[/red]")
            continue
        _auto_sync_segment(
            iface_name=iface_name,
            subnet_cidr=str(net),
            predicted_gw=None,
            known_used_ips=set(),
            session=session,
        )
        return


def _run_manual_alias_flow(session: SessionState) -> None:
    """Sub-opsi cepat untuk menambahkan IP alias di segmen tertentu tanpa sniffing."""
    iface = choose_interface(session, allow_down=True, prefer_wired=True)
    if iface is None:
        return
    _capture_snapshot(iface.name, session)
    _ensure_interface_admin_up(iface.name)

    while True:
        _manual_sync_loop(iface.name, session)
        if not prompt_confirm("Tambah IP alias segmen lain di interface ini?", default=False):
            break


def _auto_sync_segment(
    iface_name: str,
    subnet_cidr: str,
    predicted_gw: Optional[str],
    known_used_ips: set[str],
    session: SessionState,
) -> None:
    """Cari kandidat IP kosong di segmen, uji ARP Duplicate, dan terapkan ke interface."""
    net = ipaddress.IPv4Network(subnet_cidr, strict=False)
    usable_hosts = [str(h) for h in net.hosts()]
    if not usable_hosts:
        show_error(f"Subnet {subnet_cidr} tidak memiliki host IP yang dapat dipakai.")
        return

    high_end = [
        ip for ip in reversed(usable_hosts[-6:])
        if ip != predicted_gw and ip not in known_used_ips
    ][:5]

    topo = get_network_topology()
    iface_info = topo.get_interface(iface_name)
    current_ips = {c.split("/", 1)[0] for c in (iface_info.ipv4_cidrs if iface_info else [])}

    already_in_segment = [ip for ip in current_ips if ipaddress.IPv4Address(ip) in net]
    if already_in_segment:
        console.print(
            f"[green]Info:[/green] Interface {iface_name} sudah memiliki IP satu segmen: "
            f"[bold]{', '.join(already_in_segment)}[/bold]."
        )
        if not prompt_confirm("Tetap ingin menambahkan IP baru/cadangan di segmen ini?", default=False):
            return

    free_candidates: list[str] = []
    with console.status(
        f"[cyan]Menguji kandidat IP kosong di {subnet_cidr} (ARP Duplicate Check)...[/cyan]",
        spinner="dots",
    ):
        for cand in high_end:
            if cand in current_ips:
                continue
            if _is_ip_free_arp(cand, iface_name):
                free_candidates.append(cand)

        if not free_candidates:
            extended = [
                ip for ip in reversed(usable_hosts[:-6][-20:])
                if ip != predicted_gw and ip not in known_used_ips and ip not in current_ips
            ]
            for cand in extended:
                if _is_ip_free_arp(cand, iface_name):
                    free_candidates.append(cand)
                if len(free_candidates) >= 3:
                    break

    chosen_ip: Optional[str] = None
    if free_candidates:
        console.print(f"\n[bold green]Kandidat IP kosong terverifikasi di {subnet_cidr}:[/bold green]")
        opt_table = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
        for idx, cand in enumerate(free_candidates, start=1):
            tag = " [dim](Rekomendasi)[/dim]" if idx == 1 else ""
            opt_table.add_row(f"[cyan][{idx}][/cyan]", f"{cand}/{net.prefixlen}{tag}")
        manual_opt = len(free_candidates) + 1
        opt_table.add_row(f"[cyan][{manual_opt}][/cyan]", "Masukkan IP manual di segmen ini")
        console.print(opt_table)

        pick = prompt_int("Pilih kandidat IP", 1, manual_opt, default=1)
        if pick <= len(free_candidates):
            chosen_ip = free_candidates[pick - 1]
    else:
        show_warning(f"Kandidat IP ujung atas di {subnet_cidr} sudah terpakai semua.")

    while chosen_ip is None:
        raw_ip = prompt_text(f"Masukkan IP manual di dalam segmen {subnet_cidr}")
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            console.print("[red]Alamat IP tidak valid.[/red]")
            continue
        if ip_obj not in net or str(ip_obj) in {str(net.network_address), str(net.broadcast_address)}:
            console.print(f"[red]IP harus berada di dalam rentang host valid {subnet_cidr}.[/red]")
            continue
        if str(ip_obj) in current_ips:
            console.print(f"[yellow]IP {ip_obj} sudah terpasang di {iface_name}.[/yellow]")
            continue
        if not _is_ip_free_arp(str(ip_obj), iface_name):
            console.print(f"[red]PERINGATAN: IP {ip_obj} merespons ARP (sudah dipakai perangkat lain)![/red]")
            if not prompt_confirm("Tetap paksa pakai IP ini? (Tidak disarankan)", default=False):
                continue
        chosen_ip = str(ip_obj)

    ip_cidr = f"{chosen_ip}/{net.prefixlen}"
    res = subprocess.run(
        ["ip", "addr", "add", ip_cidr, "dev", iface_name],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip()
        show_error(f"Gagal menambahkan {ip_cidr} ke {iface_name}: {err}")
        return

    added_gw: Optional[str] = None
    if predicted_gw and topo.default_gateway is None:
        if prompt_confirm(
            f"Tambahkan default gateway sementara {predicted_gw} lewat {iface_name}?",
            default=False,
        ):
            gw_res = subprocess.run(
                ["ip", "route", "replace", "default", "via", predicted_gw, "dev", iface_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            if gw_res.returncode == 0:
                added_gw = predicted_gw
            else:
                show_warning(f"Gagal menambahkan rute gateway: {gw_res.stderr.strip()}")
    elif predicted_gw and topo.default_gateway:
        console.print(
            f"[dim]Gateway default aktif ({topo.default_gateway} via {topo.default_interface}) "
            f"dipertahankan agar koneksi internet/Wi-Fi tidak terganggu.[/dim]"
        )

    session.added_temp_ips.append(
        AddedIpRecord(interface=iface_name, ip_cidr=ip_cidr, gateway=added_gw)
    )
    show_success(
        f"Berhasil menyinkronkan IP [bold]{ip_cidr}[/bold] pada interface [bold]{iface_name}[/bold]."
        + (f"\nGateway sementara: {added_gw}" if added_gw else "")
    )


def _is_ip_free_arp(ip: str, iface_name: str) -> bool:
    """Uji ganda ARP (arping -D + scapy ARP) untuk memastikan IP benar-benar kosong."""
    responded_arping, _ = run_arping(
        ip=ip,
        interface=iface_name,
        count=1,
        timeout=1,
        duplicate_check=True,
    )
    if responded_arping:
        return False

    try:
        from scapy.all import ARP, Ether, srp  # type: ignore

        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            iface=iface_name,
            timeout=0.7,
            verbose=0,
        )
        return len(ans) == 0
    except Exception:
        return True


def _run_restore_flow(session: SessionState) -> None:
    """Restore 1 Klik: hapus semua IP sementara & kembalikan konfigurasi interface semula."""
    target_ifaces = list(
        dict.fromkeys(
            [rec.interface for rec in session.added_temp_ips]
            + list(session.interface_snapshots.keys())
        )
    )

    if not target_ifaces:
        topo = get_network_topology()
        chosen = choose_interface(session, topo=topo, allow_down=True, prefer_wired=True)
        if chosen is None:
            return
        target_ifaces = [chosen.name]

    for ifname in target_ifaces:
        remaining: list[AddedIpRecord] = []
        for rec in session.added_temp_ips:
            if rec.interface != ifname:
                remaining.append(rec)
                continue
            if rec.gateway:
                try:
                    subprocess.run(
                        ["ip", "route", "del", "default", "via", rec.gateway, "dev", ifname],
                        capture_output=True,
                        check=False,
                        timeout=5,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    pass
            try:
                subprocess.run(
                    ["ip", "addr", "del", rec.ip_cidr, "dev", ifname],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        session.added_temp_ips = remaining

        snap = session.interface_snapshots.get(ifname)
        nm_restored = False
        if shutil.which("nmcli") is not None:
            try:
                if snap and snap.nm_connection:
                    res = subprocess.run(
                        ["nmcli", "connection", "up", snap.nm_connection, "ifname", ifname],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    nm_restored = res.returncode == 0
                if not nm_restored:
                    res = subprocess.run(
                        ["nmcli", "device", "reapply", ifname],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10,
                    )
                    if res.returncode != 0:
                        res = subprocess.run(
                            ["nmcli", "device", "connect", ifname],
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=15,
                        )
                    nm_restored = res.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                nm_restored = False

        topo_after = get_network_topology()
        after_iface = topo_after.get_interface(ifname)
        after_ips = (
            ", ".join(after_iface.ipv4_cidrs)
            if after_iface and after_iface.ipv4_cidrs
            else "(Tidak ada IP / Menunggu DHCP)"
        )
        nm_note = "NetworkManager profile dipulihkan." if nm_restored else "IP sementara dibersihkan."
        show_success(
            f"Restore interface [bold]{ifname}[/bold] selesai ({nm_note})\n"
            f"Status IP saat ini: [cyan]{after_ips}[/cyan]",
            title="Restore Berhasil",
        )
