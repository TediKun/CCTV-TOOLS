"""Modul 11–16: Audit Keamanan & Hardening Jaringan (defensif & ringan)."""

from __future__ import annotations

import ipaddress
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Optional

from rich import box
from rich.table import Table

from cctvtools.modules.cctv_troubleshoot import probe_rtsp_thorough
from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import require_binaries, select_subnet_target
from cctvtools.utils.nmap_parser import (
    NmapExecutionError,
    parse_nmap_hosts,
    parse_ssl_enum_ciphers,
    parse_upnp_info,
    run_nmap_xml,
)
from cctvtools.utils.session import HostRecord, SessionState
from cctvtools.utils.ui import (
    build_host_lookup,
    console,
    prompt_confirm,
    prompt_text,
    select_target_ips,
    show_error,
    show_module_header,
    show_success,
    show_warning,
    status_badge,
)

INSECURE_PORT_ADVICE: dict[tuple[int, str], tuple[str, str]] = {
    (21, "tcp"): ("FTP", "Nonaktifkan FTP atau gunakan SFTP/HTTPS untuk transfer konfigurasi."),
    (22, "tcp"): ("SSH", "Pastikan SSH hanya aktif jika perlu, gunakan kunci SSH & batasi akses IP admin."),
    (23, "tcp"): ("Telnet", "SEGERA nonaktifkan Telnet di menu konfigurasi kamera/NVR (tidak terenkripsi)."),
    (69, "udp"): ("TFTP", "Nonaktifkan TFTP bila tidak sedang recovery firmware."),
    (161, "udp"): ("SNMP", "Nonaktifkan SNMP v1/v2c atau ganti ke SNMPv3 terenkripsi dengan community non-default."),
}


def run_insecure_port_audit(session: SessionState) -> None:
    """Modul 11: Audit Port Tidak Aman (21, 22, 23 TCP & 69, 161 UDP)."""
    show_module_header(
        "Modul 11: Audit Port Tidak Aman",
        "Mendeteksi layanan warisan/tidak terenkripsi (FTP 21, SSH 22, Telnet 23, TFTP 69, SNMP 161)",
    )
    if not require_binaries("nmap"):
        return

    target_subnet, _, _ = select_subnet_target(session)
    try:
        root = run_nmap_xml(
            [
                "-sS",
                "-sU",
                "-p",
                "T:21,22,23,U:69,161",
                "--open",
                "--max-retries",
                "1",
                "--host-timeout",
                "20s",
                "-T4",
                target_subnet,
            ],
            status_text=f"Mengaudit port layanan warisan pada {target_subnet}...",
        )
        hosts = parse_nmap_hosts(root, source="insecure_port_audit")
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    findings: list[tuple[str, str, str, str, str]] = []
    for host in hosts:
        for port in host.ports:
            if port.state != "open":
                continue
            key = (port.port, port.protocol)
            if key in INSECURE_PORT_ADVICE:
                svc_name, advice = INSECURE_PORT_ADVICE[key]
                findings.append(
                    (host.ip, host.vendor or "-", f"{port.port}/{port.protocol} ({svc_name})", "BERISIKO" if port.port != 22 else "PERIKSA", advice)
                )

    if not findings:
        show_success(
            f"Tidak ditemukan port warisan/berisiko terbuka pada {target_subnet}.",
            title="Audit Port Bersih",
        )
        export_report(
            module_name="audit_port",
            target=target_subnet,
            headers=["IP", "Vendor", "Port_Layanan", "Status", "Rekomendasi"],
            rows=[],
            summary_lines=[f"Target: {target_subnet}", "Temuan: 0 port berisiko terbuka"],
            title="Audit Port Tidak Aman",
            session=session,
        )
        return

    table = Table(title=f"Temuan Port Berisiko ({len(findings)})", box=box.ROUNDED)
    table.add_column("IP", style="bold cyan")
    table.add_column("Vendor")
    table.add_column("Port & Layanan", style="bold yellow")
    table.add_column("Status", justify="center")
    table.add_column("Rekomendasi Hardening")

    for ip, vendor, port_svc, status_txt, advice in findings:
        badge = status_badge("risk") if status_txt == "BERISIKO" else status_badge("warn", "PERIKSA")
        table.add_row(ip, vendor, port_svc, badge, advice)

    console.print()
    console.print(table)

    export_report(
        module_name="audit_port",
        target=target_subnet,
        headers=["IP", "Vendor", "Port_Layanan", "Status", "Rekomendasi"],
        rows=findings,
        summary_lines=[f"Target: {target_subnet}", f"Total Temuan: {len(findings)}"],
        title="Audit Port Tidak Aman",
        session=session,
    )


def _extract_onvif_stream_uris_noauth(
    media_url: str,
    timeout: float = 3.0,
) -> tuple[str, list[str], str]:
    """Uji GetProfiles (dan GetStreamUri jika berhasil) tanpa autentikasi ke ONVIF media service.

    Mengembalikan (status_penilaian: 'AMAN'|'BERISIKO'|'N/A', list_rtsp_paths, catatan_detail).
    """
    profiles_soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:trt="http://www.onvif.org/ver10/media/wsdl">'
        "<s:Body><trt:GetProfiles/></s:Body>"
        "</s:Envelope>"
    )
    code, body = _post_soap(media_url, profiles_soap, timeout=timeout)
    if code in (401, 403) or _soap_is_unauthorized(body):
        return "AMAN", [], f"GetProfiles ditolak ({code or 'SOAP NotAuthorized'})"
    if code != 200 or "Profiles" not in body:
        return "N/A", [], f"Media service tidak merespons ({code or body})"

    tokens = _parse_onvif_profile_tokens(body)
    if not tokens:
        return "BERISIKO", [], "GetProfiles mengembalikan 200 OK tanpa login!"

    # Coba ambil GetStreamUri untuk profile pertama tanpa auth
    stream_soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema">'
        "<s:Body><trt:GetStreamUri>"
        "<trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream>"
        "<tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup>"
        f"<trt:ProfileToken>{tokens[0]}</trt:ProfileToken>"
        "</trt:GetStreamUri></s:Body>"
        "</s:Envelope>"
    )
    s_code, s_body = _post_soap(media_url, stream_soap, timeout=timeout)
    rtsp_paths: list[str] = []
    if s_code == 200 and not _soap_is_unauthorized(s_body):
        uri = _extract_xml_text_by_tag(s_body, "Uri")
        if uri and uri.lower().startswith("rtsp://"):
            parsed = urllib.parse.urlparse(uri)
            parsed_path = parsed.path or "/"
            if parsed.query:
                parsed_path = f"{parsed_path}?{parsed.query}"
            rtsp_paths.append(parsed_path)
            return "BERISIKO", rtsp_paths, f"GetProfiles & GetStreamUri terbuka tanpa auth ({parsed_path})"
    if s_code in (401, 403) or _soap_is_unauthorized(s_body):
        return "PERINGATAN", [], "GetProfiles terbuka tanpa auth, namun GetStreamUri meminta login"
    return "BERISIKO", [], "GetProfiles mengembalikan 200 OK tanpa login"


def _post_soap(url: str, payload: str, timeout: float = 3.0) -> tuple[Optional[int], str]:
    """Kirim request SOAP POST ke endpoint ONVIF."""
    req = urllib.request.Request(
        url,
        data=payload.encode("utf-8"),
        headers={
            "Content-Type": "application/soap+xml; charset=utf-8",
            "User-Agent": "cctvtools/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as exc:
        body = exc.read(16384).decode("utf-8", errors="ignore")
        return exc.code, body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, str(exc)


def _soap_is_unauthorized(body: str) -> bool:
    """Deteksi apakah body SOAP Fault menandakan penolakan autentikasi."""
    low = body.lower()
    return any(
        token in low
        for token in ("notauthorized", "unauthorized", "authentication", "securityerror", "401")
    )


def _parse_onvif_profile_tokens(xml_text: str) -> list[str]:
    """Ambil atribut token dari elemen Profiles pada respons GetProfiles."""
    tokens: list[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return tokens
    for elem in root.iter():
        if elem.tag.split("}", 1)[-1] == "Profiles":
            tok = elem.get("token")
            if tok:
                tokens.append(tok)
    return tokens


def _extract_xml_text_by_tag(xml_text: str, tag_name: str) -> str:
    """Ambil isi teks elemen pertama berdasarkan nama tag tanpa namespace."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ""
    for elem in root.iter():
        if elem.tag.split("}", 1)[-1] == tag_name and elem.text:
            return elem.text.strip()
    return ""


def _derive_media_service_url(device_url: str) -> str:
    """Turunkan URL ONVIF media_service secara aman dari URL device_service."""
    parsed = urllib.parse.urlparse(device_url)
    if "device_service" in parsed.path.lower():
        new_path = parsed.path.replace("device_service", "media_service").replace(
            "Device_Service", "media_service"
        )
        if new_path != parsed.path:
            return urllib.parse.urlunparse(parsed._replace(path=new_path))
    return urllib.parse.urlunparse(parsed._replace(path="/onvif/media_service"))


def probe_onvif_auth(ip: str, known_xaddrs: str = "") -> tuple[str, str, str, list[str]]:
    """Uji autentikasi ONVIF GetDeviceInformation dan GetProfiles/GetStreamUri.

    Mengembalikan (status_penilaian, endpoint_diuji, keterangan, discovered_rtsp_paths).
    """
    dev_info_soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        "<s:Body><tds:GetDeviceInformation/></s:Body>"
        "</s:Envelope>"
    )

    candidate_urls: list[str] = []
    if known_xaddrs and known_xaddrs != "-":
        for item in known_xaddrs.split():
            if item.startswith("http://") or item.startswith("https://"):
                candidate_urls.append(item)
    for port in (80, 8000, 8080, 8899):
        candidate_urls.append(f"http://{ip}:{port}/onvif/device_service")
    candidate_urls = list(dict.fromkeys(candidate_urls))

    for url in candidate_urls:
        code, body = _post_soap(url, dev_info_soap, timeout=2.5)
        if code is None:
            continue

        media_url = _derive_media_service_url(url)

        if code in (401, 403) or _soap_is_unauthorized(body):
            # Pastikan media service juga terkunci
            m_status, discovered_paths, m_note = _extract_onvif_stream_uris_noauth(media_url, timeout=2.5)
            if m_status == "BERISIKO":
                return "BERISIKO", media_url, m_note, discovered_paths
            return "AMAN", url, f"GetDeviceInformation wajib login (HTTP {code or 'SOAP Fault'})", discovered_paths

        if code == 200 and ("GetDeviceInformationResponse" in body or "Manufacturer" in body or "Model" in body):
            # Beberapa kamera mengizinkan DeviceInfo di level pre-auth; verifikasi GetProfiles/GetStreamUri
            m_status, discovered_paths, m_note = _extract_onvif_stream_uris_noauth(media_url, timeout=2.5)
            if m_status == "BERISIKO":
                return "BERISIKO", media_url, f"DeviceInfo & {m_note}", discovered_paths
            if m_status == "AMAN":
                return "PERINGATAN", url, "GetDeviceInformation terbuka, namun GetProfiles wajib login", discovered_paths
            return "BERISIKO", url, "GetDeviceInformation mengembalikan 200 OK tanpa autentikasi", discovered_paths

    return "TIDAK TERDETEKSI", "-", "Endpoint ONVIF tidak merespons", []


def run_rtsp_onvif_auth_audit(session: SessionState) -> None:
    """Modul 12: Cek Autentikasi RTSP (DESCRIBE) & ONVIF tanpa kredensial."""
    show_module_header(
        "Modul 12: Cek Autentikasi RTSP & ONVIF",
        "Audit menyeluruh RTSP DESCRIBE (root + path vendor) & ONVIF GetDeviceInformation/GetProfiles tanpa login",
    )

    ips, target_label = select_target_ips(
        session, allow_file=True, prefer_cctv=True, allow_cidr=False
    )
    host_lookup = build_host_lookup(session)

    rows: list[list[str]] = []
    table = Table(title="Hasil Audit Autentikasi RTSP & ONVIF", box=box.ROUNDED)
    table.add_column("IP", style="bold cyan")
    table.add_column("Layanan")
    table.add_column("Endpoint / Path")
    table.add_column("Penilaian", justify="center")
    table.add_column("Detail Respons")

    with console.status(f"[cyan]Mengaudit autentikasi RTSP & ONVIF pada {len(ips)} IP...[/cyan]"):
        for ip in ips:
            known = host_lookup.get(ip)
            known_xaddrs = known.onvif_xaddrs if known else ""

            # Cek ONVIF lebih dulu agar jika ada URI stream, ikut diuji di RTSP DESCRIBE
            onvif_verdict, onvif_url, onvif_detail, extra_rtsp_paths = probe_onvif_auth(
                ip, known_xaddrs=known_xaddrs
            )

            rtsp_res = probe_rtsp_thorough(
                ip, port=554, method="DESCRIBE", extra_paths=extra_rtsp_paths, timeout=2.5
            )

            if rtsp_res.status_code == 401 or rtsp_res.status_code == 403:
                rtsp_verdict = "AMAN"
                rtsp_badge = status_badge("safe")
            elif rtsp_res.status_code == 200:
                rtsp_verdict = "BERISIKO"
                rtsp_badge = status_badge("risk")
            elif rtsp_res.status_code is None:
                rtsp_verdict = "OFFLINE/TUTUP"
                rtsp_badge = f"[dim]{rtsp_res.status_text}[/dim]"
            else:
                rtsp_verdict = "PERIKSA"
                rtsp_badge = status_badge("warn", rtsp_res.status_text)

            table.add_row(ip, "RTSP (554)", rtsp_res.path, rtsp_badge, rtsp_res.status_text)
            rows.append([ip, "RTSP", f"rtsp://{ip}:554{rtsp_res.path}", rtsp_verdict, rtsp_res.status_text])

            if onvif_verdict == "AMAN":
                onvif_badge = status_badge("safe")
            elif onvif_verdict == "BERISIKO":
                onvif_badge = status_badge("risk")
            elif onvif_verdict == "PERINGATAN":
                onvif_badge = status_badge("warn", "PERINGATAN")
            else:
                onvif_badge = "[dim]N/A[/dim]"

            table.add_row(ip, "ONVIF", onvif_url, onvif_badge, onvif_detail)
            rows.append([ip, "ONVIF", onvif_url, onvif_verdict, onvif_detail])

    console.print()
    console.print(table)

    risky_count = sum(1 for r in rows if r[3] == "BERISIKO")
    export_report(
        module_name="auth_audit_rtsp_onvif",
        target=target_label,
        headers=["IP", "Layanan", "Endpoint", "Penilaian", "Detail"],
        rows=rows,
        summary_lines=[
            f"Total Target IP: {len(ips)}",
            f"Temuan BERISIKO (Tanpa Autentikasi): {risky_count}",
        ],
        title="Audit Autentikasi RTSP & ONVIF",
        session=session,
    )


def run_upnp_audit(session: SessionState) -> None:
    """Modul 13: Cek Eksposur UPnP (UDP 1900)."""
    show_module_header(
        "Modul 13: Cek Eksposur UPnP",
        "Mendeteksi perangkat/NVR/router yang mengaktifkan UPnP (UDP port 1900)",
    )
    if not require_binaries("nmap"):
        return

    target_subnet, _, _ = select_subnet_target(session)
    try:
        root = run_nmap_xml(
            ["-sU", "-p", "1900", "--script", "upnp-info", "--max-retries", "1", target_subnet],
            status_text=f"Memeriksa layanan UPnP (UDP 1900) pada {target_subnet}...",
        )
        results = parse_upnp_info(root)
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    if not results:
        show_success(
            f"Tidak ditemukan perangkat dengan layanan UPnP aktif pada {target_subnet}.",
            title="UPnP Bersih",
        )
        export_report(
            module_name="upnp_audit",
            target=target_subnet,
            headers=["IP", "Vendor", "Server", "Location", "Layanan_Diekspos"],
            rows=[],
            summary_lines=[f"Target: {target_subnet}", "Temuan UPnP: 0"],
            title="Audit Eksposur UPnP",
            session=session,
        )
        return

    table = Table(title=f"Perangkat dengan UPnP Aktif ({len(results)})", box=box.ROUNDED)
    table.add_column("IP", style="bold cyan")
    table.add_column("Vendor")
    table.add_column("Server")
    table.add_column("Location URL")
    table.add_column("Detail Layanan")

    export_rows: list[list[str]] = []
    for item in results:
        table.add_row(
            item["ip"],
            item["vendor"] or "-",
            item["server"] or "-",
            item["location"] or "-",
            item["details"] or "-",
        )
        export_rows.append(
            [
                item["ip"],
                item["vendor"] or "-",
                item["server"] or "-",
                item["location"] or "-",
                item["details"] or "-",
            ]
        )

    console.print()
    console.print(table)
    show_warning(
        "Disarankan menonaktifkan UPnP pada NVR/kamera/router jika tidak dibutuhkan "
        "agar port tidak terbuka otomatis ke internet."
    )

    export_report(
        module_name="upnp_audit",
        target=target_subnet,
        headers=["IP", "Vendor", "Server", "Location", "Layanan_Diekspos"],
        rows=export_rows,
        summary_lines=[f"Target: {target_subnet}", f"Perangkat UPnP Aktif: {len(results)}"],
        title="Audit Eksposur UPnP",
        session=session,
    )


def run_tls_audit(session: SessionState) -> None:
    """Modul 14: Audit Enkripsi SSL/TLS pada port 443 & 8443."""
    show_module_header(
        "Modul 14: Audit Enkripsi SSL/TLS",
        "Memeriksa dukungan HTTPS & mendeteksi protokol usang (SSLv3, TLSv1.0, TLSv1.1)",
    )
    if not require_binaries("nmap"):
        return

    target_subnet, _, _ = select_subnet_target(session)
    try:
        root = run_nmap_xml(
            ["-p", "443,8443", "--script", "ssl-enum-ciphers", "-T4", target_subnet],
            status_text=f"Mengaudit SSL/TLS (443, 8443) pada {target_subnet}...",
        )
        findings = parse_ssl_enum_ciphers(root)
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    if not findings:
        show_warning(
            f"Tidak ditemukan layanan HTTPS aktif (port 443/8443) pada {target_subnet}.\n"
            "(Perangkat mungkin masih memakai HTTP port 80 tanpa enkripsi)."
        )
        return

    table = Table(title=f"Hasil Audit SSL/TLS ({len(findings)} layanan HTTPS)", box=box.ROUNDED)
    table.add_column("IP", style="bold cyan")
    table.add_column("Port", justify="right")
    table.add_column("Protokol Terdukung")
    table.add_column("Grade Terlemah", justify="center")
    table.add_column("Status", justify="center")
    table.add_column("Catatan")

    export_rows: list[list[str]] = []
    for item in findings:
        protos_str = ", ".join(item["protocols"])  # type: ignore[arg-type]
        dep = item["deprecated"]  # type: ignore[assignment]
        weak = item["weak_ciphers"]  # type: ignore[assignment]
        is_risky = bool(item["is_risky"])

        notes: list[str] = []
        if dep:
            notes.append(f"Protokol usang aktif: {', '.join(dep)}")
        if weak:
            notes.append(f"Cipher lemah ({len(weak)})")
        if not notes:
            notes.append("Hanya protokol modern (TLS 1.2/1.3)")

        note_str = "; ".join(notes)
        badge = status_badge("risk") if is_risky else status_badge("safe")
        status_txt = "BERISIKO" if is_risky else "AMAN"

        table.add_row(
            str(item["ip"]),
            str(item["port"]),
            protos_str,
            str(item["least_strength"]),
            badge,
            note_str,
        )
        export_rows.append(
            [str(item["ip"]), str(item["port"]), protos_str, str(item["least_strength"]), status_txt, note_str]
        )

    console.print()
    console.print(table)

    export_report(
        module_name="ssl_tls_audit",
        target=target_subnet,
        headers=["IP", "Port", "Protokol", "Grade_Terlemah", "Status", "Catatan"],
        rows=export_rows,
        summary_lines=[
            f"Target: {target_subnet}",
            f"Total Layanan HTTPS: {len(findings)}",
            f"Berisiko (Protokol Usang/Cipher Lemah): {sum(1 for f in findings if f['is_risky'])}",
        ],
        title="Audit Enkripsi SSL/TLS",
        session=session,
    )


def run_firmware_inventory(session: SessionState) -> None:
    """Modul 15: Inventaris Versi Service & Firmware siap ekspor CSV."""
    show_module_header(
        "Modul 15: Inventaris Versi Service & Firmware",
        "Mengumpulkan product, version, dan banner service untuk pengecekan update firmware vendor",
    )
    if not require_binaries("nmap"):
        return

    hosts_with_ports = [h for h in session.last_alive_hosts if h.ports]
    hosts: list[HostRecord] = []
    target_label = session.last_scan_subnet or "manual"

    if hosts_with_ports and prompt_confirm(
        f"Gunakan data service dari hasil Deep Scan terakhir ({len(hosts_with_ports)} perangkat)?",
        default=True,
    ):
        hosts = hosts_with_ports
        target_label = session.last_scan_subnet or f"cache_{len(hosts)}ip"
    else:
        target_subnet, _, _ = select_subnet_target(session)
        target_label = target_subnet
        try:
            root = run_nmap_xml(
                [
                    "-sV",
                    "--script",
                    "http-title",
                    "-p",
                    "80,443,554,8000,8080,8443,37777,34567,8899",
                    "--version-intensity",
                    "5",
                    "-T4",
                    target_subnet,
                ],
                status_text=f"Mengumpulkan versi service & banner pada {target_subnet}...",
            )
            hosts = parse_nmap_hosts(root, source="firmware_inventory")
            session.update_hosts(hosts, subnet=target_subnet)
        except NmapExecutionError as exc:
            show_error(str(exc))
            return

    table = Table(title="Inventaris Service & Firmware Perangkat", box=box.ROUNDED)
    table.add_column("IP", style="bold cyan")
    table.add_column("Vendor")
    table.add_column("Port", justify="right")
    table.add_column("Service")
    table.add_column("Versi / Produk Terdeteksi")
    table.add_column("Extra Info / HTTP Title")

    export_rows: list[list[str]] = []
    for host in hosts:
        if not host.ports:
            continue
        for p in host.ports:
            if p.state != "open":
                continue
            ver = " ".join(part for part in (p.product, p.version) if part) or "-"
            extra_parts = [p.extrainfo] if p.extrainfo else []
            if "http-title" in p.scripts and p.scripts["http-title"]:
                extra_parts.append(p.scripts["http-title"].replace("\n", " "))
            extra = " | ".join(extra_parts) or "-"

            table.add_row(
                host.ip,
                host.vendor or "-",
                f"{p.port}/{p.protocol}",
                p.service or "-",
                ver,
                extra,
            )
            export_rows.append(
                [host.ip, host.vendor or "-", f"{p.port}/{p.protocol}", p.service or "-", ver, extra]
            )

    if not export_rows:
        show_warning("Tidak ada informasi service/versi port terbuka yang ditemukan.")
        return

    console.print()
    console.print(table)

    export_report(
        module_name="inventaris_firmware",
        target=target_label,
        headers=["IP", "Vendor", "Port", "Service", "Versi_Terdeteksi", "Extra_Info"],
        rows=export_rows,
        summary_lines=[
            f"Target: {target_label}",
            f"Total Entri Service: {len(export_rows)}",
        ],
        title="Inventaris Versi Service & Firmware",
        session=session,
    )


def run_segmentation_check(session: SessionState) -> None:
    """Modul 16: Cek Segmentasi / Isolasi Jaringan antar VLAN/subnet."""
    show_module_header(
        "Modul 16: Cek Segmentasi / Isolasi Jaringan",
        "Menguji apakah firewall isolasi antar VLAN/subnet kantor berhasil memblokir akses",
    )
    if not require_binaries("nmap"):
        return

    _ = session
    while True:
        target = prompt_text(
            "Masukkan subnet/IP tujuan yang seharusnya terisolasi (mis. 10.10.20.0/24 atau 10.10.20.5)"
        )
        try:
            if "/" in target:
                net = ipaddress.IPv4Network(target, strict=False)
                if net.prefixlen < 22 and not prompt_confirm(
                    f"Subnet /{net.prefixlen} cukup besar ({net.num_addresses:,} IP). Tetap lanjut?",
                    default=False,
                ):
                    continue
                target_norm = str(net)
            else:
                target_norm = str(ipaddress.IPv4Address(target))
            break
        except ValueError:
            console.print("[red]Format IP atau CIDR tujuan tidak valid.[/red]")

    try:
        # 1. Uji TCP connect ringan ke port umum sensitif tanpa ping discovery (-Pn)
        tcp_root = run_nmap_xml(
            ["-sT", "-Pn", "-p", "22,80,443,445,3389", "--max-retries", "1", "--open", "-T4", target_norm],
            status_text=f"Menguji keterjangkauan TCP (22,80,443,445,3389) ke {target_norm}...",
        )
        reachable_hosts = parse_nmap_hosts(tcp_root, source="segmentation_tcp")

        # 2. Uji apakah ICMP ping juga tembus
        icmp_root = run_nmap_xml(
            ["-sn", "-PE", "--max-retries", "1", target_norm],
            status_text=f"Menguji keterjangkauan ICMP ke {target_norm}...",
        )
        icmp_hosts = parse_nmap_hosts(icmp_root, source="segmentation_icmp")
    except NmapExecutionError as exc:
        show_error(str(exc))
        return

    open_findings: list[list[str]] = []
    for h in reachable_hosts:
        for p in h.ports:
            if p.state == "open":
                open_findings.append([h.ip, str(p.port), p.service or "-", "TEMBUS (Port Terbuka)"])

    if open_findings:
        show_error(
            f"TEMBUS! Ditemukan {len(open_findings)} port pada {target_norm} yang masih bisa diakses dari jaringan ini.\n"
            "Perlu perbaikan aturan firewall isolasi antar VLAN/subnet.",
            title="ISOLASI TEMBUS",
        )
        table = Table(title="Port Tujuan yang Dapat Dijangkau", box=box.ROUNDED, border_style="red")
        table.add_column("IP Tujuan", style="bold red")
        table.add_column("Port", justify="right")
        table.add_column("Layanan")
        table.add_column("Status")
        for row in open_findings:
            table.add_row(row[0], row[1], row[2], status_badge("risk", "TEMBUS"))
        console.print(table)
    elif icmp_hosts:
        show_warning(
            f"Port TCP (22,80,443,445,3389) terblokir, tetapi ICMP ping masih tembus ke {len(icmp_hosts)} host di {target_norm}.\n"
            "Pertimbangkan memblokir ICMP lintas VLAN bila isolasi penuh diinginkan.",
            title="ISOLASI PARSIAL (ICMP Tembus)",
        )
        for h in icmp_hosts:
            open_findings.append([h.ip, "ICMP", "ping", "ICMP TEMBUS"])
    else:
        show_success(
            f"TERISOLASI (Aman): Tidak ada port uji maupun ICMP dari {target_norm} yang dapat dijangkau.",
            title="TERISOLASI (Aman)",
        )

    verdict = "TEMBUS" if any("Port" in r[3] for r in open_findings) else ("PARSIAL_ICMP" if icmp_hosts else "TERISOLASI")
    export_report(
        module_name="cek_segmentasi",
        target=target_norm,
        headers=["IP_Tujuan", "Port_Protokol", "Layanan", "Status"],
        rows=open_findings or [[target_norm, "22,80,443,445,3389 / ICMP", "-", "TERISOLASI (Aman)"]],
        summary_lines=[
            f"Target Tujuan: {target_norm}",
            f"Kesimpulan Isolasi: {verdict}",
        ],
        title="Cek Segmentasi / Isolasi Jaringan",
        session=session,
    )
