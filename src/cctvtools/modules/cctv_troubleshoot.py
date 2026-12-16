"""Modul 5, 6, 17, 18: ONVIF Discovery, RTSP/ffprobe Check, Vendor SADP/Dahua, & Audit Jam NTP."""

from __future__ import annotations

import email.utils
import getpass
import ipaddress
import json
import re
import select
import shutil
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from rich import box
from rich.table import Table

from cctvtools.utils.exporter import (
    export_report,
    finalize_user_file_owner,
    prepare_user_output_path,
    sanitize_filename_token,
)
from cctvtools.utils.network import (
    choose_interface,
    ip_sort_key,
    lookup_oui_vendor,
    require_binaries,
    run_arping,
)
from xml.sax.saxutils import escape as _xml_escape
from cctvtools.utils.ui import show_warning as _show_warning
from cctvtools.utils.onvif_client import (
    build_soap_envelope,
    derive_media_service_url,
    discover_onvif_device_url,
    extract_xml_text_by_tag,
    parse_onvif_profiles,
    post_onvif_soap,
    soap_is_unauthorized,
)
from cctvtools.utils.session import HostRecord, SessionState
from cctvtools.utils.ui import (
    build_host_lookup,
    console,
    prompt_confirm,
    prompt_int,
    prompt_text,
    select_target_ips,
    show_error,
    show_module_header,
    show_success,
    show_warning,
    status_badge,
)

WS_DISCOVERY_ADDR = "239.255.255.250"
WS_DISCOVERY_PORT = 3702
SADP_MULTICAST_ADDR = "239.255.255.250"
SADP_PORT = 37020
DAHUA_PORT = 37810

COMMON_RTSP_PATHS: tuple[str, ...] = (
    "/",
    "/Streaming/Channels/101",
    "/cam/realmonitor?channel=1&subtype=0",
    "/live/ch00_0",
    "/h264",
    "/stream1",
    "/onvif1",
)


@dataclass
class RtspProbeResult:
    """Hasil pemeriksaan endpoint RTSP pada satu kamera."""

    ip: str
    port: int
    path: str
    method: str
    status_code: Optional[int]
    status_text: str
    server: str = "-"
    public_methods: str = "-"
    date_header: str = ""
    error: str = ""

    @property
    def url(self) -> str:
        """URL RTSP yang diuji."""
        return f"rtsp://{self.ip}:{self.port}{self.path}"


def _build_ws_discovery_probe(target_type: str = "dn:NetworkVideoTransformer") -> bytes:
    """Bangun paket SOAP WS-Discovery Probe standar ONVIF."""
    msg_id = f"uuid:{uuid.uuid4()}"
    xml_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        "<s:Header>"
        f"<a:MessageID>{msg_id}</a:MessageID>"
        "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
        "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
        "</s:Header>"
        "<s:Body>"
        "<d:Probe>"
        f"<d:Types>{target_type}</d:Types>"
        "</d:Probe>"
        "</s:Body>"
        "</s:Envelope>"
    )
    return xml_body.encode("utf-8")


def parse_ws_discovery_response(xml_bytes: bytes, source_ip: str) -> Optional[dict[str, str]]:
    """Ekstrak informasi kamera ONVIF dari respons XML WS-Discovery ProbeMatches."""
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8", errors="ignore"))
    except ET.ParseError:
        return None

    xaddrs = ""
    scopes_text = ""
    types_text = ""

    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        text = (elem.text or "").strip()
        if tag == "XAddrs" and text and not xaddrs:
            xaddrs = text
        elif tag == "Scopes" and text and not scopes_text:
            scopes_text = text
        elif tag == "Types" and text and not types_text:
            types_text = text

    if not xaddrs and not scopes_text:
        return None

    name = ""
    hardware = ""
    mac = ""
    for scope in scopes_text.split():
        decoded = urllib.parse.unquote(scope)
        match = re.search(r"/(name|hardware|mac)/(.+)", decoded, re.IGNORECASE)
        if not match:
            continue
        kind, val = match.group(1).lower(), match.group(2).strip()
        if kind == "name" and not name:
            name = val
        elif kind == "hardware" and not hardware:
            hardware = val
        elif kind == "mac" and not mac:
            mac = _normalize_mac(val)

    model_label = " ".join(part for part in (name, hardware) if part) or "-"
    return {
        "ip": source_ip,
        "mac": mac,
        "model": model_label,
        "xaddrs": xaddrs or "-",
        "types": types_text or "-",
    }


def _normalize_mac(raw: str) -> str:
    """Normalisasi MAC address ke format XX:XX:XX:XX:XX:XX."""
    hex_only = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(hex_only) == 12:
        return ":".join(hex_only[i : i + 2].upper() for i in range(0, 12, 2))
    return raw.upper()


def _create_bound_udp_socket(
    iface_name: str,
    iface_ip: Optional[str],
    broadcast: bool = False,
) -> socket.socket:
    """Buat UDP socket yang terikat ke interface terpilih untuk multicast/broadcast."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    if broadcast:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    if hasattr(socket, "SO_BINDTODEVICE"):
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                iface_name.encode("utf-8") + b"\x00",
            )
        except OSError:
            pass

    if iface_ip:
        try:
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_MULTICAST_IF,
                socket.inet_aton(iface_ip),
            )
        except OSError:
            pass

    sock.bind(("0.0.0.0", 0))
    return sock


def run_onvif_discovery(
    session: SessionState,
    iface_name: Optional[str] = None,
    listen_sec: Optional[int] = None,
) -> None:
    """Modul 5: ONVIF / Broadcast Discovery (WS-Discovery UDP 239.255.255.250:3702)."""
    show_module_header(
        "Modul 5: ONVIF / Broadcast Discovery",
        "Menemukan kamera ONVIF melalui multicast WS-Discovery (239.255.255.250:3702)",
    )

    iface = choose_interface(session, allow_down=False, prefer_wired=True, explicit_name=iface_name)
    if iface is None:
        return

    dur = listen_sec or (6 if session.non_interactive else prompt_int("Durasi mendengarkan respons ONVIF (detik)", 3, 20, default=6))
    devices = discover_onvif_devices(iface.name, iface.primary_ip, dur)

    if not devices:
        show_warning(
            "Tidak ada kamera ONVIF yang merespons WS-Discovery.\n"
            "Jika kamera baru belum diaktivasi, coba Menu [17] Discovery Vendor (SADP/Dahua)."
        )
        return

    host_records: list[HostRecord] = []
    for dev in devices:
        mac = dev["mac"]
        if not mac and iface.primary_ip:
            try:
                net = ipaddress.IPv4Interface(iface.primary_cidr or "").network
                if ipaddress.IPv4Address(dev["ip"]) in net:
                    _, macs = run_arping(dev["ip"], interface=iface.name, count=1, timeout=1)
                    if macs:
                        mac = macs[0]
            except ValueError:
                pass
        vendor = lookup_oui_vendor(mac)
        dev["mac"] = mac
        dev["vendor"] = vendor

        model_display = dev["model"]
        if vendor and model_display == "-":
            model_display = vendor
        elif vendor and vendor.lower() not in model_display.lower():
            model_display = f"{vendor} / {model_display}"
        dev["display_model"] = model_display

        host_records.append(
            HostRecord(
                ip=dev["ip"],
                mac=mac,
                vendor=vendor,
                is_cctv=True,
                device_hint=model_display,
                onvif_xaddrs=dev["xaddrs"],
                source="onvif_discovery",
            )
        )

    session.update_hosts(host_records, cctv_only=True)

    table = Table(title=f"Kamera ONVIF Terdeteksi ({len(devices)})", box=box.ROUNDED)
    table.add_column("IP Kamera", style="bold cyan")
    table.add_column("MAC")
    table.add_column("Manufacturer / Model")
    table.add_column("XAddrs (URL ONVIF)")

    export_rows: list[list[str]] = []
    for dev in devices:
        table.add_row(
            dev["ip"],
            dev["mac"] or "-",
            dev["display_model"],
            dev["xaddrs"],
        )
        export_rows.append(
            [dev["ip"], dev["mac"] or "-", dev["display_model"], dev["xaddrs"]]
        )

    console.print()
    console.print(table)

    export_report(
        module_name="onvif_discovery",
        target=iface.name,
        headers=["IP_Kamera", "MAC", "Manufacturer_Model", "XAddrs"],
        rows=export_rows,
        summary_lines=[
            f"Interface: {iface.name}",
            f"Total Kamera ONVIF: {len(devices)}",
        ],
        title="ONVIF Broadcast Discovery",
        session=session,
    )


def discover_onvif_devices(
    iface_name: str,
    iface_ip: Optional[str],
    listen_sec: int = 6,
) -> list[dict[str, str]]:
    """Kirim WS-Discovery multicast Probe dan kumpulkan respons selama listen_sec detik."""
    sock = _create_bound_udp_socket(iface_name, iface_ip, broadcast=False)
    found: dict[str, dict[str, str]] = {}

    try:
        sock.settimeout(0.5)
        probes = (
            _build_ws_discovery_probe("dn:NetworkVideoTransformer"),
            _build_ws_discovery_probe("tds:Device"),
        )

        with console.status(
            f"[cyan]Mengirim WS-Discovery multicast lewat {iface_name} ({listen_sec}s)...[/cyan]",
            spinner="dots",
        ):
            for payload in probes:
                try:
                    sock.sendto(payload, (WS_DISCOVERY_ADDR, WS_DISCOVERY_PORT))
                except OSError:
                    pass

            deadline = time.monotonic() + listen_sec
            resent = False
            while time.monotonic() < deadline:
                if not resent and (deadline - time.monotonic()) <= (listen_sec / 2):
                    resent = True
                    for payload in probes:
                        try:
                            sock.sendto(payload, (WS_DISCOVERY_ADDR, WS_DISCOVERY_PORT))
                        except OSError:
                            pass
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break

                src_ip = addr[0]
                parsed = parse_ws_discovery_response(data, src_ip)
                if parsed:
                    existing = found.get(src_ip)
                    if not existing or (existing["model"] == "-" and parsed["model"] != "-"):
                        found[src_ip] = parsed
    finally:
        sock.close()

    return [found[ip] for ip in sorted(found.keys(), key=ip_sort_key)]


def _build_sadp_probe() -> bytes:
    """Bangun paket probe XML multicast Hikvision SADP (UDP 37020)."""
    uid = str(uuid.uuid4()).upper()
    return f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid}</Uuid><Types>inquiry</Types></Probe>'.encode(
        "utf-8"
    )


def _build_dahua_probe() -> bytes:
    """Bangun paket DHIP DHDiscover.search (UDP 37810)."""
    payload = json.dumps(
        {"method": "DHDiscover.search", "params": {"mac": "", "uni": 1}},
        separators=(",", ":"),
    ).encode("utf-8")
    plen = len(payload)
    header = struct.pack("<IIIII I I I", 0x20, 0x50494844, 0, 0, plen, 0, plen, 0)
    return header + payload


def parse_sadp_response(raw: bytes, src_ip: str) -> Optional[dict[str, str]]:
    """Parse respons XML Hikvision SADP ProbeMatch."""
    text = raw.decode("utf-8", errors="ignore").strip()
    if "<" not in text:
        return None
    try:
        root = ET.fromstring(text[text.index("<") :])
    except ET.ParseError:
        return None

    def find_tag(tag_name: str) -> str:
        for el in root.iter():
            if el.tag.split("}", 1)[-1].lower() == tag_name.lower() and el.text:
                return el.text.strip()
        return ""

    ip = find_tag("IPv4Address") or src_ip
    mac = _normalize_mac(find_tag("MAC")) if find_tag("MAC") else ""
    model = find_tag("DeviceDescription") or find_tag("DeviceType") or "Hikvision"
    sn = find_tag("DeviceSN") or "-"
    fw = find_tag("SoftwareVersion") or "-"
    activated_raw = find_tag("Activated").lower()
    if activated_raw == "true":
        activated = "Aktif"
    elif activated_raw == "false":
        activated = "Belum Aktivasi"
    else:
        activated = "-"

    if not ip and not mac:
        return None

    return {
        "vendor": "Hikvision (SADP)",
        "ip": ip,
        "mac": mac,
        "model": model,
        "serial": sn,
        "firmware": fw,
        "status": activated,
    }


def parse_dahua_discovery_response(raw: bytes, src_ip: str) -> Optional[dict[str, str]]:
    """Parse respons Dahua DHDiscover (header DHIP + JSON atau JSON murni)."""
    brace_idx = raw.find(b"{")
    if brace_idx < 0:
        return None
    try:
        obj = json.loads(raw[brace_idx:].decode("utf-8", errors="ignore").rstrip("\x00"))
    except json.JSONDecodeError:
        return None

    if not isinstance(obj, dict):
        return None

    params = obj.get("params") if isinstance(obj.get("params"), dict) else obj
    dev = params.get("deviceInfo") if isinstance(params.get("deviceInfo"), dict) else params

    ipv4 = dev.get("IPv4Address")
    ip = ipv4.get("IPAddress", "") if isinstance(ipv4, dict) else str(dev.get("IPAddress", "") or "")
    ip = ip or src_ip
    mac_raw = str(dev.get("Mac") or dev.get("mac") or "")
    mac = _normalize_mac(mac_raw) if mac_raw else ""
    model = str(dev.get("DeviceType") or dev.get("DeviceClass") or "Dahua")
    sn = str(dev.get("SerialNo") or dev.get("SN") or "-")
    fw = str(dev.get("Version") or dev.get("SoftwareVersion") or "-")

    init_val = dev.get("Init")
    if init_val is None:
        status = "-"
    elif isinstance(init_val, bool):
        status = "Aktif" if init_val else "Belum Aktivasi"
    else:
        status = "Belum Aktivasi" if str(init_val) in ("0", "false", "False") else "Aktif"

    return {
        "vendor": "Dahua (DHDiscover)",
        "ip": ip,
        "mac": mac,
        "model": model,
        "serial": sn,
        "firmware": fw,
        "status": status,
    }


def run_vendor_discovery(
    session: SessionState,
    iface_name: Optional[str] = None,
    listen_sec: Optional[int] = None,
) -> None:
    """Modul 17: Discovery Khusus Vendor (Hikvision SADP & Dahua ConfigTool) di terminal."""
    show_module_header(
        "Modul 17: Discovery Vendor (Hikvision SADP & Dahua)",
        "Menemukan kamera Hikvision (UDP 37020) & Dahua (UDP 37810) termasuk kamera belum aktivasi",
    )

    iface = choose_interface(session, allow_down=False, prefer_wired=True, explicit_name=iface_name)
    if iface is None:
        return

    listen_sec = listen_sec or (5 if session.non_interactive else prompt_int("Durasi pencarian vendor (detik)", 3, 20, default=5))

    sock_sadp = _create_bound_udp_socket(iface.name, iface.primary_ip, broadcast=True)
    sock_dahua = _create_bound_udp_socket(iface.name, iface.primary_ip, broadcast=True)
    discovered: dict[tuple[str, str], dict[str, str]] = {}

    try:
        sadp_probe = _build_sadp_probe()
        dahua_probe = _build_dahua_probe()

        with console.status(
            f"[cyan]Mengirim probe SADP (37020) & DHDiscover (37810) lewat {iface.name} ({listen_sec}s)...[/cyan]",
            spinner="dots",
        ):
            for _ in range(2):
                for target in ((SADP_MULTICAST_ADDR, SADP_PORT), ("255.255.255.255", SADP_PORT)):
                    try:
                        sock_sadp.sendto(sadp_probe, target)
                    except OSError:
                        pass
                for target in ((SADP_MULTICAST_ADDR, DAHUA_PORT), ("255.255.255.255", DAHUA_PORT)):
                    try:
                        sock_dahua.sendto(dahua_probe, target)
                    except OSError:
                        pass

                deadline = time.monotonic() + (listen_sec / 2.0)
                while time.monotonic() < deadline:
                    readable, _, _ = select.select([sock_sadp, sock_dahua], [], [], 0.3)
                    for s in readable:
                        try:
                            data, addr = s.recvfrom(65535)
                        except OSError:
                            continue
                        if s is sock_sadp:
                            parsed = parse_sadp_response(data, addr[0])
                        else:
                            parsed = parse_dahua_discovery_response(data, addr[0])
                        if parsed:
                            key = (parsed["ip"], parsed["mac"] or parsed["vendor"])
                            discovered[key] = parsed
    finally:
        sock_sadp.close()
        sock_dahua.close()

    items = sorted(discovered.values(), key=lambda d: ip_sort_key(d["ip"]))
    if not items:
        show_warning(
            "Tidak ada kamera Hikvision/Dahua yang merespons SADP/DHDiscover.\n"
            "Pastikan perangkat terhubung di segmen Layer-2 yang sama pada switch."
        )
        return

    hosts: list[HostRecord] = []
    table = Table(title=f"Perangkat Vendor Terdeteksi ({len(items)})", box=box.ROUNDED)
    table.add_column("Protokol", style="cyan")
    table.add_column("IP Kamera", style="bold green")
    table.add_column("MAC")
    table.add_column("Model / Tipe")
    table.add_column("Serial Number")
    table.add_column("Firmware")
    table.add_column("Aktivasi", justify="center")

    export_rows: list[list[str]] = []
    for d in items:
        act_styled = (
            f"[red]{d['status']}[/red]"
            if "Belum" in d["status"]
            else (f"[green]{d['status']}[/green]" if d["status"] == "Aktif" else "-")
        )
        table.add_row(d["vendor"], d["ip"], d["mac"] or "-", d["model"], d["serial"], d["firmware"], act_styled)
        export_rows.append([d["vendor"], d["ip"], d["mac"] or "-", d["model"], d["serial"], d["firmware"], d["status"]])
        hosts.append(
            HostRecord(
                ip=d["ip"],
                mac=d["mac"],
                vendor=d["vendor"],
                is_cctv=True,
                device_hint=f"{d['model']} (SN: {d['serial']}, FW: {d['firmware']})",
                source="vendor_discovery",
            )
        )

    session.update_hosts(hosts, cctv_only=True)
    console.print()
    console.print(table)

    export_report(
        module_name="vendor_discovery",
        target=iface.name,
        headers=["Protokol", "IP", "MAC", "Model", "Serial_Number", "Firmware", "Status_Aktivasi"],
        rows=export_rows,
        summary_lines=[f"Interface: {iface.name}", f"Total Terdeteksi: {len(items)}"],
        title="Discovery Vendor (SADP & Dahua)",
        session=session,
    )


def probe_rtsp_endpoint(
    ip: str,
    port: int = 554,
    path: str = "/",
    method: str = "OPTIONS",
    timeout: float = 3.0,
) -> RtspProbeResult:
    """Kirim satu request RTSP (OPTIONS atau DESCRIBE) via TCP socket."""
    norm_path = path if path.startswith("/") else f"/{path}"
    uri = f"rtsp://{ip}:{port}{norm_path}"
    req_lines = [
        f"{method} {uri} RTSP/1.0",
        "CSeq: 1",
        "User-Agent: cctvtools/1.0",
    ]
    if method == "DESCRIBE":
        req_lines.append("Accept: application/sdp")
    req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        sock.sendall(req_bytes)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            joined = b"".join(chunks)
            if b"\r\n\r\n" in joined or b"\n\n" in joined:
                break
        raw_resp = b"".join(chunks).decode("utf-8", errors="ignore")
        return parse_rtsp_response(ip, port, norm_path, method, raw_resp)
    except socket.timeout:
        return RtspProbeResult(
            ip=ip,
            port=port,
            path=norm_path,
            method=method,
            status_code=None,
            status_text="Timeout",
            error="Timeout",
        )
    except ConnectionRefusedError:
        return RtspProbeResult(
            ip=ip,
            port=port,
            path=norm_path,
            method=method,
            status_code=None,
            status_text="Refused",
            error="Connection Refused",
        )
    except OSError as exc:
        return RtspProbeResult(
            ip=ip,
            port=port,
            path=norm_path,
            method=method,
            status_code=None,
            status_text=f"Error ({exc.strerror or exc})",
            error=str(exc),
        )
    finally:
        sock.close()


def parse_rtsp_response(
    ip: str,
    port: int,
    path: str,
    method: str,
    raw_resp: str,
) -> RtspProbeResult:
    """Parse baris status RTSP dan header Server / Public / Date."""
    lines = [ln.strip() for ln in raw_resp.replace("\r\n", "\n").split("\n") if ln.strip()]
    if not lines:
        return RtspProbeResult(
            ip=ip,
            port=port,
            path=path,
            method=method,
            status_code=None,
            status_text="No Response",
            error="Respons kosong",
        )

    first = lines[0]
    status_code: Optional[int] = None
    status_text = first
    match = re.match(r"RTSP/\d+\.\d+\s+(\d{3})\s*(.*)", first, re.IGNORECASE)
    if match:
        status_code = int(match.group(1))
        reason = match.group(2).strip()
        status_text = f"{status_code} {reason}".strip()

    server = "-"
    public_methods = "-"
    date_header = ""
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "server":
            server = val
        elif kl == "public":
            public_methods = val
        elif kl == "date":
            date_header = val

    return RtspProbeResult(
        ip=ip,
        port=port,
        path=path,
        method=method,
        status_code=status_code,
        status_text=status_text,
        server=server,
        public_methods=public_methods,
        date_header=date_header,
    )


def probe_rtsp_thorough(
    ip: str,
    port: int = 554,
    method: str = "OPTIONS",
    extra_paths: Optional[list[str]] = None,
    timeout: float = 2.5,
) -> RtspProbeResult:
    """Uji RTSP secara menyeluruh pada '/' lalu path vendor umum bila mendapat 404/400."""
    paths = list(dict.fromkeys(list(COMMON_RTSP_PATHS) + (extra_paths or [])))
    first_result = probe_rtsp_endpoint(ip, port=port, path=paths[0], method=method, timeout=timeout)

    if first_result.status_code is None or first_result.status_code in (200, 401, 403):
        return first_result

    best = first_result
    for path in paths[1:]:
        res = probe_rtsp_endpoint(ip, port=port, path=path, method=method, timeout=timeout)
        if res.status_code is None:
            break
        if res.status_code in (200, 401):
            return res
        if res.status_code == 403 and best.status_code not in (200, 401):
            best = res
    return best


def parse_ffprobe_stream_json(raw_json: str) -> dict[str, object]:
    """Ekstrak codec video, resolusi, FPS, dan bitrate (kbps) dari JSON output ffprobe."""
    data = json.loads(raw_json)
    streams = data.get("streams") or []
    fmt = data.get("format") or {}

    video = next((s for s in streams if s.get("codec_type") == "video"), None)
    if not video:
        return {"ok": False, "error": "Tidak ada video stream ditemukan"}

    codec = str(video.get("codec_name", "-")).upper()
    if codec == "HEVC":
        codec = "H.265 (HEVC)"
    elif codec == "H264":
        codec = "H.264"

    width = video.get("width", 0)
    height = video.get("height", 0)
    resolution = f"{width}x{height}" if width and height else "-"

    fps_raw = str(video.get("avg_frame_rate") or video.get("r_frame_rate") or "0/1")
    fps_val = 0.0
    if "/" in fps_raw:
        num, den = fps_raw.split("/", 1)
        try:
            if float(den) > 0:
                fps_val = round(float(num) / float(den), 1)
        except ValueError:
            pass

    bitrate_raw = video.get("bit_rate") or fmt.get("bit_rate")
    bitrate_kbps: Optional[float] = None
    if bitrate_raw is not None:
        try:
            bitrate_kbps = round(float(bitrate_raw) / 1000.0, 1)
        except (ValueError, TypeError):
            pass

    return {
        "ok": True,
        "codec": codec,
        "resolution": resolution,
        "fps": fps_val,
        "bitrate_kbps": bitrate_kbps,
    }


def _inspect_rtsp_streams_ffprobe(
    results: list[RtspProbeResult],
    session: SessionState,
) -> None:
    """Inspeksi detail codec/resolusi/FPS/bitrate via ffprobe + opsional snapshot .jpg."""
    active_results = [r for r in results if r.status_code in (200, 401, 403)]
    if not active_results:
        return
    if not require_binaries("ffprobe"):
        return

    use_auth = any(r.status_code in (401, 403) for r in active_results)
    username = ""
    password = ""
    if use_auth or prompt_confirm("Gunakan username/password RTSP untuk inspeksi stream?", default=False):
        username = prompt_text("Username RTSP", default="admin")
        password = getpass.getpass("Password RTSP (disembunyikan, hanya di memori): ")

    take_snap = False
    if shutil.which("ffmpeg") is not None:
        take_snap = prompt_confirm("Sekalian ambil 1 frame snapshot .jpg ke ~/cctvtools_reports/?", default=False)

    table = Table(title="Detail Stream Video (ffprobe)", box=box.ROUNDED)
    table.add_column("IP Kamera", style="bold cyan")
    table.add_column("Stream Path")
    table.add_column("Codec")
    table.add_column("Resolusi")
    table.add_column("FPS", justify="right")
    table.add_column("Bitrate (kbps)", justify="right")
    table.add_column("Snapshot")

    snap_dir_info: list[str] = []
    with console.status("[cyan]Menganalisis metadata video stream via ffprobe...[/cyan]"):
        for r in active_results:
            stream_path = r.path if r.path != "/" else "/Streaming/Channels/101"
            auth_part = ""
            if username:
                auth_part = f"{urllib.parse.quote(username, safe='')}:{urllib.parse.quote(password, safe='')}@"
            url_with_auth = f"rtsp://{auth_part}{r.ip}:{r.port}{stream_path}"

            try:
                proc = subprocess.run(
                    [
                        "ffprobe",
                        "-v",
                        "quiet",
                        "-print_format",
                        "json",
                        "-show_streams",
                        "-show_format",
                        "-rtsp_transport",
                        "tcp",
                        url_with_auth,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    info = parse_ffprobe_stream_json(proc.stdout)
                else:
                    info = {"ok": False, "error": "Gagal decode stream / Auth salah / Path berbeda"}
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
                info = {"ok": False, "error": str(exc)}

            if info.get("ok"):
                kbps = info.get("bitrate_kbps")
                if isinstance(kbps, float) and kbps > 0:
                    session.last_measured_bitrates_kbps.append(kbps)
                snap_status = "-"
                if take_snap:
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    snap_name = f"snapshot_{sanitize_filename_token(r.ip)}_{ts}.jpg"
                    snap_path, owner = prepare_user_output_path(snap_name)
                    try:
                        ff_res = subprocess.run(
                            [
                                "ffmpeg",
                                "-y",
                                "-rtsp_transport",
                                "tcp",
                                "-i",
                                url_with_auth,
                                "-frames:v",
                                "1",
                                "-q:v",
                                "2",
                                str(snap_path),
                            ],
                            capture_output=True,
                            check=False,
                            timeout=12,
                        )
                        if ff_res.returncode == 0 and snap_path.exists():
                            finalize_user_file_owner(snap_path, owner)
                            snap_status = snap_path.name
                            snap_dir_info.append(str(snap_path))
                        else:
                            snap_status = "Gagal"
                    except (OSError, subprocess.TimeoutExpired):
                        snap_status = "Timeout"

                table.add_row(
                    r.ip,
                    stream_path,
                    str(info["codec"]),
                    str(info["resolution"]),
                    str(info["fps"]),
                    f"{kbps:.1f}" if isinstance(kbps, float) else "-",
                    snap_status,
                )
            else:
                table.add_row(
                    r.ip,
                    stream_path,
                    "[red]Error[/red]",
                    "-",
                    "-",
                    "-",
                    str(info.get("error", "-")),
                )

    console.print()
    console.print(table)
    if snap_dir_info:
        console.print(f"[green]Snapshot tersimpan:[/green] {', '.join(snap_dir_info)}")


def run_rtsp_check(session: SessionState) -> None:
    """Modul 6: RTSP Stream Check & opsional inspeksi ffprobe/snapshot."""
    show_module_header(
        "Modul 6: RTSP Stream Check",
        "Menguji respons protokol RTSP (port 554) + opsi inspeksi Codec/Resolusi/FPS via ffprobe",
    )

    ips, target_label = select_target_ips(
        session, allow_file=True, prefer_cctv=True, allow_cidr=False
    )
    if not ips:
        _show_warning("Tidak ada target IP yang dipilih.")
        return
    port = prompt_int("Port RTSP target", 1, 65535, default=554)

    results: list[RtspProbeResult] = []
    with console.status(f"[cyan]Menguji layanan RTSP pada {len(ips)} IP (port {port})...[/cyan]"):
        for ip in ips:
            results.append(probe_rtsp_thorough(ip, port=port, method="OPTIONS"))

    table = Table(title=f"Hasil Pemeriksaan RTSP (Port {port})", box=box.ROUNDED)
    table.add_column("IP Kamera", style="bold cyan")
    table.add_column("Path Diuji")
    table.add_column("Status RTSP")
    table.add_column("Header Server")
    table.add_column("Public Methods")

    export_rows: list[list[str]] = []
    for res in results:
        if res.status_code == 200:
            status_styled = f"[bold green]{res.status_text}[/bold green]"
        elif res.status_code == 401:
            status_styled = f"[yellow]{res.status_text}[/yellow]"
        elif res.status_code in (403, 404):
            status_styled = f"[cyan]{res.status_text}[/cyan]"
        else:
            status_styled = f"[red]{res.status_text}[/red]"

        table.add_row(res.ip, res.path, status_styled, res.server, res.public_methods)
        export_rows.append([res.ip, str(res.port), res.path, res.status_text, res.server, res.public_methods])

    console.print()
    console.print(table)

    if any(r.status_code in (200, 401, 403) for r in results):
        console.print()
        if prompt_confirm("Ingin cek Codec/Resolusi/FPS/Bitrate via ffprobe & ambil snapshot?", default=False):
            _inspect_rtsp_streams_ffprobe(results, session)

    ok_count = sum(1 for r in results if r.status_code in (200, 401))
    export_report(
        module_name="rtsp_check",
        target=target_label,
        headers=["IP", "Port", "Path", "Status_RTSP", "Server", "Public_Methods"],
        rows=export_rows,
        summary_lines=[
            f"Total Diuji: {len(results)}",
            f"Layanan RTSP Aktif (200/401): {ok_count}",
        ],
        title="RTSP Stream Check",
        session=session,
    )


def parse_onvif_system_datetime(xml_text: str) -> Optional[datetime]:
    """Parse tanggal & waktu UTC dari respons SOAP ONVIF GetSystemDateAndTime."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    utc_node = None
    for el in root.iter():
        if el.tag.split("}", 1)[-1] == "UTCDateTime":
            utc_node = el
            break
    if utc_node is None:
        return None

    vals: dict[str, int] = {}
    for el in utc_node.iter():
        tag = el.tag.split("}", 1)[-1]
        if tag in ("Year", "Month", "Day", "Hour", "Minute", "Second") and el.text:
            try:
                vals[tag] = int(el.text.strip())
            except ValueError:
                return None

    if len(vals) < 6:
        return None
    try:
        return datetime(
            vals["Year"],
            vals["Month"],
            vals["Day"],
            vals["Hour"],
            vals["Minute"],
            vals["Second"],
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None


def _fetch_camera_utc_time(ip: str, known_xaddrs: str = "") -> tuple[Optional[datetime], str]:
    """Ambil waktu UTC kamera via ONVIF GetSystemDateAndTime, HTTP Date, atau RTSP Date."""
    soap_req = build_soap_envelope(
        "<tds:GetSystemDateAndTime/>",
        extra_namespaces='xmlns:tds="http://www.onvif.org/ver10/device/wsdl"',
    )
    urls = []
    if known_xaddrs and known_xaddrs != "-":
        urls.extend(u for u in known_xaddrs.split() if u.startswith(("http://", "https://")))
    urls.extend([f"http://{ip}:80/onvif/device_service", f"http://{ip}:8000/onvif/device_service", f"http://{ip}:8080/onvif/device_service"])

    for url in dict.fromkeys(urls):
        code, body = post_onvif_soap(url, soap_req, timeout=2.0)
        if code == 200:
            dt = parse_onvif_system_datetime(body)
            if dt:
                return dt, "ONVIF GetSystemDateAndTime"

    # Fallback HTTP HEAD port 80 / 8080
    for port in (80, 8080):
        try:
            req = urllib.request.Request(f"http://{ip}:{port}/", method="HEAD")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                date_hdr = resp.headers.get("Date")
                if date_hdr:
                    parsed_dt = _parse_rfc_date(date_hdr)
                    if parsed_dt:
                        return parsed_dt, f"HTTP:{port} Date"
        except urllib.error.HTTPError as exc:
            try:
                date_hdr = exc.headers.get("Date") if exc.headers else None
                if date_hdr:
                    parsed_dt = _parse_rfc_date(date_hdr)
                    if parsed_dt:
                        return parsed_dt, f"HTTP:{port} Date"
            finally:
                exc.close()
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

    # Fallback RTSP Date header
    rtsp_res = probe_rtsp_endpoint(ip, port=554, path="/", method="OPTIONS", timeout=2.0)
    if rtsp_res.date_header:
        parsed_dt = _parse_rfc_date(rtsp_res.date_header)
        if parsed_dt:
            return parsed_dt, "RTSP Date Header"

    return None, "-"


def _parse_rfc_date(date_str: str) -> Optional[datetime]:
    """Parse header Date HTTP/RTSP menjadi datetime UTC."""
    try:
        dt = email.utils.parsedate_to_datetime(date_str)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def run_ntp_time_audit(session: SessionState) -> None:
    """Modul 18: Cek Sinkronisasi Jam Kamera (NTP / Time Drift Audit)."""
    show_module_header(
        "Modul 18: Audit Sinkronisasi Jam Kamera (NTP)",
        "Mendeteksi selisih waktu kamera vs jam sistem agar playback rekaman & HTTPS tidak error",
    )

    ips, target_label = select_target_ips(
        session, allow_file=True, prefer_cctv=True, allow_cidr=False
    )
    if not ips:
        _show_warning("Tidak ada target IP yang dipilih.")
        return
    host_lookup = build_host_lookup(session)

    table = Table(title="Hasil Audit Sinkronisasi Jam Kamera (UTC)", box=box.ROUNDED)
    table.add_column("IP Kamera", style="bold cyan")
    table.add_column("Sumber Waktu")
    table.add_column("Waktu Kamera (UTC)")
    table.add_column("Waktu Referensi (UTC)")
    table.add_column("Selisih (detik)", justify="right")
    table.add_column("Status", justify="center")

    export_rows: list[list[str]] = []
    drift_count = 0

    with console.status(f"[cyan]Memeriksa jam sistem pada {len(ips)} kamera...[/cyan]"):
        for ip in ips:
            known = host_lookup.get(ip)
            xaddrs = known.onvif_xaddrs if known else ""
            cam_dt, source = _fetch_camera_utc_time(ip, known_xaddrs=xaddrs)
            ref_dt = datetime.now(timezone.utc)

            if cam_dt is None:
                table.add_row(ip, "-", "-", ref_dt.strftime("%Y-%m-%d %H:%M:%S"), "-", "[dim]TIDAK TERBACA[/dim]")
                export_rows.append([ip, "-", "-", ref_dt.strftime("%Y-%m-%d %H:%M:%S"), "-", "TIDAK TERBACA"])
                continue

            diff_sec = abs((cam_dt - ref_dt).total_seconds())
            cam_str = cam_dt.strftime("%Y-%m-%d %H:%M:%S")
            ref_str = ref_dt.strftime("%Y-%m-%d %H:%M:%S")

            if diff_sec <= 30:
                st_badge = status_badge("safe")
                st_txt = "AMAN"
            elif diff_sec <= 300:
                drift_count += 1
                st_badge = status_badge("warn", "GESER")
                st_txt = "GESER"
            else:
                drift_count += 1
                st_badge = status_badge("risk", "MELENCENG")
                st_txt = "MELENCENG"

            table.add_row(ip, source, cam_str, ref_str, f"{diff_sec:.1f}", st_badge)
            export_rows.append([ip, source, cam_str, ref_str, f"{diff_sec:.1f}", st_txt])

    console.print()
    console.print(table)
    if drift_count:
        show_warning(
            f"{drift_count} kamera memiliki selisih waktu >30 detik. "
            "Aktifkan NTP server (ke NVR atau pool.ntp.org) dan samakan timezone pada kamera tersebut."
        )

    export_report(
        module_name="ntp_time_audit",
        target=target_label,
        headers=["IP", "Sumber", "Waktu_Kamera_UTC", "Waktu_Referensi_UTC", "Selisih_Detik", "Status"],
        rows=export_rows,
        summary_lines=[
            f"Total Diperiksa: {len(ips)}",
            f"Kamera Tidak Sinkron (>30s): {drift_count}",
        ],
        title="Audit Sinkronisasi Jam Kamera (NTP)",
        session=session,
    )


def extract_onvif_uris_for_camera(
    ip: str,
    known_xaddrs: str = "",
    username: str = "",
    password: str = "",
) -> dict[str, object]:
    """Ambil daftar profil ONVIF, Stream RTSP URI (Main/Sub), dan Snapshot URI untuk 1 kamera."""
    dev_url, code, body = discover_onvif_device_url(
        ip, known_xaddrs=known_xaddrs, username=username, password=password
    )
    if dev_url is None:
        return {"ok": False, "error": "Endpoint ONVIF tidak merespons"}
    if code in (401, 403) or soap_is_unauthorized(body):
        return {"ok": False, "error": f"Autentikasi ditolak (HTTP {code or 'SOAP'})"}

    model = extract_xml_text_by_tag(body, "Model") or extract_xml_text_by_tag(body, "Manufacturer") or "-"
    media_url = derive_media_service_url(dev_url)
    prof_env = build_soap_envelope(
        "<trt:GetProfiles/>",
        extra_namespaces='xmlns:trt="http://www.onvif.org/ver10/media/wsdl"',
        username=username,
        password=password,
    )
    p_code, p_body = post_onvif_soap(media_url, prof_env, timeout=3.0, username=username, password=password)
    if p_code != 200 or soap_is_unauthorized(p_body):
        return {"ok": False, "error": f"GetProfiles gagal (HTTP {p_code or 'Error'})"}

    profiles = parse_onvif_profiles(p_body)
    if not profiles:
        return {"ok": False, "error": "Tidak ada profil media ONVIF"}

    stream_entries: list[dict[str, str]] = []
    snapshot_uri = "-"
    media_ns = (
        'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema"'
    )

    for idx, prof in enumerate(profiles[:3]):
        stream_body = (
            "<trt:GetStreamUri>"
            "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>"
            "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>"
            f"<trt:ProfileToken>{_xml_escape(prof.token)}</trt:ProfileToken>"
            "</trt:GetStreamUri>"
        )
        s_env = build_soap_envelope(stream_body, extra_namespaces=media_ns, username=username, password=password)
        s_code, s_body = post_onvif_soap(media_url, s_env, timeout=3.0, username=username, password=password)
        uri = extract_xml_text_by_tag(s_body, "Uri") if s_code == 200 else ""
        label = prof.name or prof.token
        if prof.resolution:
            label = f"{label} ({prof.resolution})"
        stream_entries.append({"profile": label, "uri": uri or f"(Gagal HTTP {s_code})"})

        if idx == 0:
            snap_env = build_soap_envelope(
                f"<trt:GetSnapshotUri><trt:ProfileToken>{_xml_escape(prof.token)}</trt:ProfileToken></trt:GetSnapshotUri>",
                extra_namespaces=media_ns,
                username=username,
                password=password,
            )
            sn_code, sn_body = post_onvif_soap(media_url, snap_env, timeout=2.5, username=username, password=password)
            if sn_code == 200:
                sn_uri = extract_xml_text_by_tag(sn_body, "Uri")
                if sn_uri:
                    snapshot_uri = sn_uri

    return {"ok": True, "model": model, "streams": stream_entries, "snapshot_uri": snapshot_uri}


def sync_onvif_time_for_camera(
    ip: str,
    known_xaddrs: str = "",
    username: str = "",
    password: str = "",
    utc_dt: Optional[datetime] = None,
) -> tuple[bool, str]:
    """Sinkronkan jam kamera lewat ONVIF SetSystemDateAndTime ke waktu UTC saat ini."""
    dev_url, code, body = discover_onvif_device_url(
        ip, known_xaddrs=known_xaddrs, username=username, password=password
    )
    if dev_url is None:
        return False, "Endpoint ONVIF tidak merespons"
    if code in (401, 403) or soap_is_unauthorized(body):
        return False, f"Autentikasi ditolak (HTTP {code or 'SOAP'})"

    now = (utc_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    set_body = (
        "<tds:SetSystemDateAndTime>"
        "<tds:DateTimeType>Manual</tds:DateTimeType>"
        "<tds:DaylightSavings>false</tds:DaylightSavings>"
        "<tds:UTCDateTime>"
        f"<tt:Time><tt:Hour>{now.hour}</tt:Hour><tt:Minute>{now.minute}</tt:Minute><tt:Second>{now.second}</tt:Second></tt:Time>"
        f"<tt:Date><tt:Year>{now.year}</tt:Year><tt:Month>{now.month}</tt:Month><tt:Day>{now.day}</tt:Day></tt:Date>"
        "</tds:UTCDateTime>"
        "</tds:SetSystemDateAndTime>"
    )
    env = build_soap_envelope(
        set_body,
        extra_namespaces=(
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
            'xmlns:tt="http://www.onvif.org/ver10/schema"'
        ),
        username=username,
        password=password,
    )
    r_code, r_body = post_onvif_soap(dev_url, env, timeout=3.0, username=username, password=password)
    if r_code == 200 and not soap_is_unauthorized(r_body) and "Fault" not in r_body:
        return True, f"Tersinkron ke {now.strftime('%Y-%m-%d %H:%M:%S')} UTC"
    reason = extract_xml_text_by_tag(r_body, "Text") or f"HTTP {r_code}"
    return False, f"Gagal ({reason})"


def reboot_onvif_camera(
    ip: str,
    known_xaddrs: str = "",
    username: str = "",
    password: str = "",
) -> tuple[bool, str]:
    """Kirim perintah ONVIF SystemReboot ke satu kamera."""
    dev_url, code, body = discover_onvif_device_url(
        ip, known_xaddrs=known_xaddrs, username=username, password=password
    )
    if dev_url is None:
        return False, "Endpoint ONVIF tidak merespons"
    if code in (401, 403) or soap_is_unauthorized(body):
        return False, f"Autentikasi ditolak (HTTP {code or 'SOAP'})"

    env = build_soap_envelope(
        "<tds:SystemReboot/>",
        extra_namespaces='xmlns:tds="http://www.onvif.org/ver10/device/wsdl"',
        username=username,
        password=password,
    )
    r_code, r_body = post_onvif_soap(dev_url, env, timeout=3.5, username=username, password=password)
    if r_code == 200 and not soap_is_unauthorized(r_body) and "Fault" not in r_body:
        msg = extract_xml_text_by_tag(r_body, "Message") or "Reboot diterima"
        return True, msg
    reason = extract_xml_text_by_tag(r_body, "Text") or f"HTTP {r_code}"
    return False, f"Gagal ({reason})"


def run_onvif_mass_config(session: SessionState) -> None:
    """Modul 23: ONVIF Mass Configurator (Stream URI Extractor, Sync Jam & Remote Reboot)."""
    show_module_header(
        "Modul 23: ONVIF Mass Configurator & URI Extractor",
        "Ambil Main/Sub Stream URI, sinkronkan jam banyak kamera, atau reboot jarak jauh via ONVIF",
    )

    ips, target_label = select_target_ips(
        session, allow_file=True, prefer_cctv=True, allow_cidr=False
    )
    if not ips:
        return

    menu = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    menu.add_row("[cyan][1][/cyan]", "Dump Main & Sub Stream RTSP URI + Snapshot URI (Siap salin)")
    menu.add_row("[cyan][2][/cyan]", "Mass Sync Jam Kamera ke Waktu Sistem (SetSystemDateAndTime)")
    menu.add_row("[cyan][3][/cyan]", "Remote Reboot Kamera (SystemReboot)")
    menu.add_row("[cyan][0][/cyan]", "Kembali ke Menu Utama")
    console.print(menu)

    action = prompt_int("Pilih aksi Modul 23", 0, 3, default=1)
    if action == 0:
        return

    username = prompt_text("Username ONVIF kamera", default="admin")
    password = getpass.getpass("Password ONVIF (disembunyikan, tidak disimpan ke file): ")
    host_lookup = build_host_lookup(session)

    if action == 1:
        table = Table(title="Daftar ONVIF Stream & Snapshot URI", box=box.ROUNDED)
        table.add_column("IP Kamera", style="bold cyan")
        table.add_column("Model")
        table.add_column("Profil")
        table.add_column("RTSP Stream URI")
        table.add_column("Snapshot URI")

        export_rows: list[list[str]] = []
        with console.status(f"[cyan]Mengambil Stream URI dari {len(ips)} kamera ONVIF...[/cyan]"):
            for ip in ips:
                known = host_lookup.get(ip)
                xaddrs = known.onvif_xaddrs if known else ""
                res = extract_onvif_uris_for_camera(ip, known_xaddrs=xaddrs, username=username, password=password)
                if not res.get("ok"):
                    err = str(res.get("error", "-"))
                    table.add_row(ip, "-", "-", f"[red]{err}[/red]", "-")
                    export_rows.append([ip, "-", "-", err, "-"])
                    continue
                model = str(res.get("model", "-"))
                snap = str(res.get("snapshot_uri", "-"))
                streams = res.get("streams") or []
                for idx, s in enumerate(streams):  # type: ignore[var-annotated]
                    table.add_row(
                        ip if idx == 0 else "",
                        model if idx == 0 else "",
                        str(s["profile"]),
                        str(s["uri"]),
                        snap if idx == 0 else "",
                    )
                    export_rows.append([ip, model, str(s["profile"]), str(s["uri"]), snap if idx == 0 else ""])

        console.print()
        console.print(table)
        export_report(
            module_name="onvif_stream_uris",
            target=target_label,
            headers=["IP", "Model", "Profil", "RTSP_URI", "Snapshot_URI"],
            rows=export_rows,
            summary_lines=[f"Total Kamera Diuji: {len(ips)}"],
            title="ONVIF Stream & Snapshot URI",
            session=session,
        )

    elif action == 2:
        table = Table(title="Hasil Mass Sync Jam Kamera (ONVIF)", box=box.ROUNDED)
        table.add_column("IP Kamera", style="bold cyan")
        table.add_column("Status", justify="center")
        table.add_column("Keterangan")

        export_rows = []
        ok_cnt = 0
        with console.status(f"[cyan]Menyinkronkan waktu pada {len(ips)} kamera...[/cyan]"):
            for ip in ips:
                known = host_lookup.get(ip)
                xaddrs = known.onvif_xaddrs if known else ""
                ok, msg = sync_onvif_time_for_camera(ip, known_xaddrs=xaddrs, username=username, password=password)
                if ok:
                    ok_cnt += 1
                table.add_row(ip, status_badge("safe", "SUKSES") if ok else status_badge("risk", "GAGAL"), msg)
                export_rows.append([ip, "SUKSES" if ok else "GAGAL", msg])

        console.print()
        console.print(table)
        show_success(f"{ok_cnt}/{len(ips)} kamera berhasil disinkronkan waktunya.") if ok_cnt else None
        export_report(
            module_name="onvif_mass_sync_time",
            target=target_label,
            headers=["IP", "Status", "Keterangan"],
            rows=export_rows,
            summary_lines=[f"Berhasil: {ok_cnt}/{len(ips)}"],
            title="ONVIF Mass Sync Jam Kamera",
            session=session,
        )

    elif action == 3:
        if not prompt_confirm(
            f"KONFIRMASI: Yakin ingin me-reboot {len(ips)} kamera secara jarak jauh sekarang?",
            default=False,
        ):
            console.print("[yellow]Remote reboot dibatalkan.[/yellow]")
            return

        table = Table(title="Hasil Remote Reboot Kamera (ONVIF)", box=box.ROUNDED)
        table.add_column("IP Kamera", style="bold cyan")
        table.add_column("Status", justify="center")
        table.add_column("Respons Kamera")

        export_rows = []
        with console.status(f"[cyan]Mengirim perintah SystemReboot ke {len(ips)} kamera...[/cyan]"):
            for ip in ips:
                known = host_lookup.get(ip)
                xaddrs = known.onvif_xaddrs if known else ""
                ok, msg = reboot_onvif_camera(ip, known_xaddrs=xaddrs, username=username, password=password)
                table.add_row(ip, status_badge("safe", "TERKIRIM") if ok else status_badge("risk", "GAGAL"), msg)
                export_rows.append([ip, "TERKIRIM" if ok else "GAGAL", msg])

        console.print()
        console.print(table)
        export_report(
            module_name="onvif_remote_reboot",
            target=target_label,
            headers=["IP", "Status", "Respons"],
            rows=export_rows,
            summary_lines=[f"Total Target Reboot: {len(ips)}"],
            title="ONVIF Remote Reboot",
            session=session,
        )
