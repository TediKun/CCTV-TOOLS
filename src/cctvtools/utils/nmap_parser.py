"""Wrapper eksekusi nmap (output XML -oX -) dan parser xml.etree.ElementTree."""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from cctvtools.utils.network import (
    classify_cctv_device,
    ip_sort_key,
    lookup_oui_vendor,
    require_binaries,
)
from cctvtools.utils.session import HostRecord, PortRecord
from cctvtools.utils.ui import console


class NmapExecutionError(RuntimeError):
    """Error saat menjalankan nmap atau mem-parsing output XML."""


def run_nmap_xml(
    args: list[str],
    status_text: str = "Menjalankan pemindaian nmap...",
    show_spinner: bool = True,
) -> ET.Element:
    """Jalankan nmap dengan output XML ke stdout (-oX -) secara aman terhadap Ctrl+C."""
    if not require_binaries("nmap"):
        raise NmapExecutionError("Binary nmap tidak ditemukan.")

    cmd = ["nmap", *args]
    if "-oX" not in cmd:
        cmd.extend(["-oX", "-"])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        if show_spinner:
            with console.status(f"[cyan]{status_text}[/cyan]", spinner="dots"):
                stdout, stderr = proc.communicate()
        else:
            stdout, stderr = proc.communicate()
    except KeyboardInterrupt:
        _terminate_process(proc)
        raise

    if proc.returncode not in (0, 1) and not stdout.strip():
        err_msg = stderr.strip() or f"nmap keluar dengan kode {proc.returncode}"
        raise NmapExecutionError(err_msg)

    xml_text = stdout.strip()
    if not xml_text:
        err_msg = stderr.strip() or "Output XML nmap kosong."
        raise NmapExecutionError(err_msg)

    try:
        return ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapExecutionError(f"Gagal mem-parsing XML nmap: {exc}") from exc


def _terminate_process(proc: subprocess.Popen[str]) -> None:
    """Hentikan proses anak nmap seketika saat pengguna menekan Ctrl+C."""
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    except OSError:
        pass


def parse_nmap_hosts(root: ET.Element, source: str = "nmap") -> list[HostRecord]:
    """Ekstrak daftar HostRecord beserta port, banner, dan klasifikasi CCTV dari XML nmap."""
    hosts: list[HostRecord] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") != "up":
            continue

        ip = ""
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            addr_type = addr_el.get("addrtype", "")
            if addr_type == "ipv4":
                ip = addr_el.get("addr", "")
            elif addr_type == "mac":
                mac = addr_el.get("addr", "").upper()
                vendor = addr_el.get("vendor", "") or vendor

        if not ip:
            continue

        if mac and not vendor:
            vendor = lookup_oui_vendor(mac)

        hostname = ""
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.get("name", "")

        ports: list[PortRecord] = []
        hint_parts: list[str] = []

        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                if state not in ("open", "open|filtered"):
                    continue

                port_num = int(port_el.get("portid", "0"))
                protocol = port_el.get("protocol", "tcp")

                svc_el = port_el.find("service")
                service = ""
                product = ""
                version = ""
                extrainfo = ""
                if svc_el is not None:
                    service = svc_el.get("name", "")
                    product = svc_el.get("product", "")
                    version = svc_el.get("version", "")
                    extrainfo = svc_el.get("extrainfo", "")

                scripts: dict[str, str] = {}
                for script_el in port_el.findall("script"):
                    sid = script_el.get("id", "")
                    sout = (script_el.get("output", "") or "").strip()
                    if sid:
                        scripts[sid] = sout

                if "http-title" in scripts and scripts["http-title"]:
                    title_clean = scripts["http-title"].replace("\n", " ").strip()
                    if "did not follow redirect" not in title_clean.lower():
                        hint_parts.append(title_clean)
                if product:
                    hint_parts.append(f"{product} {version}".strip())

                ports.append(
                    PortRecord(
                        port=port_num,
                        protocol=protocol,
                        state=state,
                        service=service,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        scripts=scripts,
                    )
                )

        # Deduplikasi device hint sambil menjaga urutan
        device_hint = " | ".join(dict.fromkeys(p for p in hint_parts if p))
        if not device_hint and hostname:
            device_hint = hostname

        is_cctv, _ = classify_cctv_device(vendor=vendor, device_hint=device_hint, ports=ports)

        hosts.append(
            HostRecord(
                ip=ip,
                mac=mac,
                vendor=vendor,
                hostname=hostname,
                is_cctv=is_cctv,
                device_hint=device_hint,
                ports=ports,
                source=source,
            )
        )

    hosts.sort(key=lambda h: ip_sort_key(h.ip))
    return hosts


def parse_dhcp_discover(root: ET.Element) -> list[dict[str, str]]:
    """Parse output script broadcast-dhcp-discover dari XML nmap."""
    offers: list[dict[str, str]] = []

    for script_el in root.findall(".//prescript/script[@id='broadcast-dhcp-discover']") + root.findall(
        ".//hostscript/script[@id='broadcast-dhcp-discover']"
    ):
        # Ambil tabel offer bila terstruktur, atau fallback parse teks output
        tables = script_el.findall("table")
        if tables:
            for tbl in tables:
                info: dict[str, str] = {}
                for elem in tbl.findall("elem"):
                    key = elem.get("key", "")
                    if key and elem.text:
                        info[key] = elem.text.strip()
                for sub_tbl in tbl.findall("table"):
                    key = sub_tbl.get("key", "")
                    vals = [e.text.strip() for e in sub_tbl.findall("elem") if e.text]
                    if key and vals:
                        info[key] = ", ".join(vals)
                if info:
                    offers.append(info)
        else:
            raw = (script_el.get("output", "") or "").strip()
            if raw:
                offers.extend(_parse_dhcp_text_blocks(raw))

    return offers


def _parse_dhcp_text_blocks(raw_output: str) -> list[dict[str, str]]:
    """Fallback parser teks output broadcast-dhcp-discover jika XML tanpa elemen tabel."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("Response ") and current:
            blocks.append(current)
            current = {}
            continue
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            current[k.strip()] = v.strip()
    if current:
        blocks.append(current)
    return blocks


def parse_upnp_info(root: ET.Element) -> list[dict[str, str]]:
    """Parse hasil script upnp-info pada port UDP 1900 dari XML nmap."""
    results: list[dict[str, str]] = []

    for host_el in root.findall("host"):
        ip = ""
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") == "ipv4":
                ip = addr_el.get("addr", "")
            elif addr_el.get("addrtype") == "mac":
                mac = addr_el.get("addr", "").upper()
                vendor = addr_el.get("vendor", "")
        if not ip:
            continue
        if mac and not vendor:
            vendor = lookup_oui_vendor(mac)

        for script_el in host_el.findall(".//port[@portid='1900']/script[@id='upnp-info']"):
            raw = (script_el.get("output", "") or "").strip()
            if not raw:
                continue
            services: list[str] = []
            location = ""
            server = ""
            for line in raw.splitlines():
                s = line.strip()
                low = s.lower()
                if low.startswith("location:"):
                    location = s.split(":", 1)[1].strip()
                elif low.startswith("server:"):
                    server = s.split(":", 1)[1].strip()
                else:
                    services.append(s)

            results.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "vendor": vendor,
                    "server": server,
                    "location": location,
                    "details": " | ".join(services) if services else raw.replace("\n", " | "),
                }
            )

    return results


def parse_ssl_enum_ciphers(root: ET.Element) -> list[dict[str, object]]:
    """Parse hasil script ssl-enum-ciphers pada port 443/8443 dari XML nmap."""
    findings: list[dict[str, object]] = []
    deprecated_protos = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}

    for host_el in root.findall("host"):
        ip = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") == "ipv4":
                ip = addr_el.get("addr", "")
                break
        if not ip:
            continue

        for port_el in host_el.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port_num = int(port_el.get("portid", "0"))
            script_el = port_el.find("script[@id='ssl-enum-ciphers']")
            if script_el is None:
                continue

            protocols: list[str] = []
            weak_notes: list[str] = []
            least_strength = ""

            for tbl in script_el.findall("table"):
                key = tbl.get("key", "")
                if key.startswith(("SSL", "TLS")):
                    protocols.append(key)
                    ciphers_tbl = tbl.find("table[@key='ciphers']")
                    if ciphers_tbl is not None:
                        for c_tbl in ciphers_tbl.findall("table"):
                            c_name = ""
                            c_strength = ""
                            for elem in c_tbl.findall("elem"):
                                ek = elem.get("key", "")
                                if ek == "name" and elem.text:
                                    c_name = elem.text.strip()
                                elif ek == "strength" and elem.text:
                                    c_strength = elem.text.strip()
                            if c_strength in ("D", "E", "F"):
                                weak_notes.append(f"{key}: {c_name} (grade {c_strength})")

            ls_elem = script_el.find("elem[@key='least strength']")
            if ls_elem is not None and ls_elem.text:
                least_strength = ls_elem.text.strip()

            # Fallback teks output jika elemen tabel XML kosong
            raw_out = (script_el.get("output", "") or "").strip()
            if not protocols and raw_out:
                for proto in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
                    if proto in raw_out:
                        protocols.append(proto)

            if not protocols:
                continue

            deprecated_found = [p for p in protocols if p in deprecated_protos]
            is_risky = bool(deprecated_found or weak_notes or least_strength in ("D", "E", "F"))

            findings.append(
                {
                    "ip": ip,
                    "port": port_num,
                    "protocols": protocols,
                    "deprecated": deprecated_found,
                    "weak_ciphers": weak_notes,
                    "least_strength": least_strength or "-",
                    "is_risky": is_risky,
                }
            )

    return findings
