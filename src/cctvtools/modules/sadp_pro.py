"""Modul 17 (SADP Pro & Dahua): Multi-Kanal SADP Discovery, 28-Field Inspector, Aktivasi, & Konfigurasi IP."""

from __future__ import annotations

import base64
import getpass
import hashlib
import ipaddress
import os
import re
import select
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from xml.sax.saxutils import escape as _xml_escape

from rich import box
from rich.panel import Panel
from rich.table import Table

from cctvtools.utils.exporter import export_report
from cctvtools.utils.network import (
    InterfaceInfo,
    choose_interface,
    ip_sort_key,
    lookup_oui_vendor,
    normalize_mac,
)
from cctvtools.utils.session import HostRecord, SessionState
from cctvtools.utils.ui import (
    console,
    expand_ip_tokens,
    prompt_confirm,
    prompt_int,
    prompt_text,
    show_error,
    show_module_header,
    show_success,
    show_warning,
)

# Kanal transportasi SADP (terverifikasi dari Sadp.dll / HCSadpSDK.xml)
SADP_MULTICAST_V4 = "239.255.255.250"
SADP_LOCAL_MULTICAST_V4 = "239.255.255.251"
SADP_MULTICAST_V6 = "ff02::c"
SADP_PORT = 37020
SADP_LOCAL_PORT = 47020

# Layer-2 Proprietary Hikvision SADP Raw Ethernet Frame
SADP_L2_ETHERTYPE = 0x8033
SADP_L2_MAGIC = b"\x21\x02\x01\x42"
SADP_L2_HLEN = 6
SADP_L2_PLEN = 4
SADP_L2_OP_INQUIRY = 0x03
SADP_L2_OP_INQUIRY_RESP = 0x04
SADP_L2_OP_UPDATE_RESP = 0x07
SADP_L2_OP_ACTIVATE_RESP = 0x0B

# Port default & ISAPI untuk Cross-Subnet Active Probe
CROSS_SUBNET_DEFAULT_PORTS: tuple[int, ...] = (80, 443, 8000, 8443)

# Sebagian kode tipe perangkat umum untuk fallback Layer-2 0x8033 tanpa XML
L2_DEVTYPE_MAP: dict[int, str] = {
    0x0029: "DS-6001HC",
    0x0401: "DS-6004HC",
    0x0402: "DS-6001HF",
    0x0403: "DS-6001F",
    0x0404: "DS-6001D",
    0x0405: "DS-6002HC",
    0x0406: "DS-6003HC",
    0x0501: "DS-6001HT",
}

WEAK_HIKVISION_PASSWORDS: set[str] = {
    "12345",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "admin",
    "admin123",
    "admin1234",
    "admin12345",
    "password",
    "qwerty123",
    "88888888",
    "00000000",
    "11111111",
}


@dataclass
class SadpDeviceRecord:
    """Representasi lengkap perangkat Hikvision SADP / ISAPI (28+ atribut ala ColumnConfig.xml)."""

    ip: str
    mac: str = ""
    vendor: str = "Hikvision SADP"
    protocol_channel: str = "SADP-Mcast-37020"
    model: str = "-"
    device_type: str = "-"
    serial: str = "-"
    firmware: str = "-"
    dsp_version: str = "-"
    boot_time: str = "-"
    ipv4_mask: str = "-"
    ipv4_gateway: str = "-"
    dhcp: str = "-"
    command_port: str = "-"
    http_port: str = "-"
    https_port: str = "-"
    enhanced_sdk_port: str = "-"
    ipv6_address: str = "-"
    ipv6_gateway: str = "-"
    ipv6_mask_len: str = "-"
    channel_no: str = "-"
    activated: str = ""
    verified: str = "-"
    hc_platform: str = "-"
    hc_platform_enable: str = "-"
    ezviz_bind: str = "-"
    salt: str = ""
    salt2: str = ""
    security_version: str = ""
    pwd_reset_ability: str = ""
    status: str = "-"
    raw_fields: dict[str, str] = field(default_factory=dict)

    @property
    def is_activated(self) -> Optional[bool]:
        """Status aktivasi dalam boolean bila diketahui."""
        val = self.activated.strip().lower()
        if val in {"true", "1", "yes", "aktif"}:
            return True
        if val in {"false", "0", "no", "belum aktivasi"}:
            return False
        if "belum" in self.status.lower():
            return False
        if self.status.lower() == "aktif":
            return True
        return None

    def to_vendor_dict(self) -> dict[str, Any]:
        """Konversi ke struktur dict kompatibel dengan modul ringkasan vendor."""
        return {
            "vendor": self.vendor,
            "ip": self.ip,
            "mac": self.mac,
            "model": self.model,
            "serial": self.serial,
            "firmware": self.firmware,
            "status": self.status,
            "channel": self.protocol_channel,
            "sadp_record": self,
        }


def merge_sadp_records(old: SadpDeviceRecord, new: SadpDeviceRecord) -> SadpDeviceRecord:
    """Gabungkan dua temuan perangkat untuk MAC/IP yang sama tanpa menghapus atribut yang terisi."""

    def _pick(cur: str, nxt: str, empty: tuple[str, ...] = ("", "-")) -> str:
        if nxt not in empty:
            return nxt
        return cur

    channels = [c for c in dict.fromkeys(old.protocol_channel.split(" + ") + new.protocol_channel.split(" + ")) if c]
    merged_raw = dict(old.raw_fields)
    merged_raw.update({k: v for k, v in new.raw_fields.items() if v})

    rec = SadpDeviceRecord(
        ip=_pick(old.ip, new.ip, ("", "-", "0.0.0.0")),
        mac=new.mac or old.mac,
        vendor=new.vendor if new.vendor not in ("", "-") else old.vendor,
        protocol_channel=" + ".join(channels),
        model=_pick(old.model, new.model),
        device_type=_pick(old.device_type, new.device_type),
        serial=_pick(old.serial, new.serial),
        firmware=_pick(old.firmware, new.firmware),
        dsp_version=_pick(old.dsp_version, new.dsp_version),
        boot_time=_pick(old.boot_time, new.boot_time),
        ipv4_mask=_pick(old.ipv4_mask, new.ipv4_mask),
        ipv4_gateway=_pick(old.ipv4_gateway, new.ipv4_gateway),
        dhcp=_pick(old.dhcp, new.dhcp),
        command_port=_pick(old.command_port, new.command_port),
        http_port=_pick(old.http_port, new.http_port),
        https_port=_pick(old.https_port, new.https_port),
        enhanced_sdk_port=_pick(old.enhanced_sdk_port, new.enhanced_sdk_port),
        ipv6_address=_pick(old.ipv6_address, new.ipv6_address, ("", "-", "::")),
        ipv6_gateway=_pick(old.ipv6_gateway, new.ipv6_gateway, ("", "-", "::")),
        ipv6_mask_len=_pick(old.ipv6_mask_len, new.ipv6_mask_len, ("", "-", "0")),
        channel_no=_pick(old.channel_no, new.channel_no),
        activated=_pick(old.activated, new.activated, ("",)),
        verified=_pick(old.verified, new.verified),
        hc_platform=_pick(old.hc_platform, new.hc_platform),
        hc_platform_enable=_pick(old.hc_platform_enable, new.hc_platform_enable),
        ezviz_bind=_pick(old.ezviz_bind, new.ezviz_bind),
        salt=_pick(old.salt, new.salt, ("",)),
        salt2=_pick(old.salt2, new.salt2, ("",)),
        security_version=_pick(old.security_version, new.security_version, ("",)),
        pwd_reset_ability=_pick(old.pwd_reset_ability, new.pwd_reset_ability, ("",)),
        status=_pick(old.status, new.status),
        raw_fields=merged_raw,
    )
    if rec.activated.lower() == "false":
        rec.status = "Belum Aktivasi"
    elif rec.activated.lower() == "true":
        rec.status = "Aktif"
    return rec


def sadp_l2_checksum(data: bytes) -> int:
    """Hitung checksum 16-bit Hikvision SADP L2 (little-endian word sum + 2x fold + NOT)."""
    total = 0
    idx = 0
    limit = len(data)
    while idx + 1 < limit:
        total += int.from_bytes(data[idx : idx + 2], "little")
        idx += 2
    if idx < limit:
        total += data[idx]
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _mac_to_bytes(mac: str) -> bytes:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(cleaned) != 12:
        return b"\x00" * 6
    return bytes.fromhex(cleaned)


def build_sadp_l2_inquiry(
    src_mac: str,
    src_ip: str = "0.0.0.0",
    seq: Optional[int] = None,
) -> bytes:
    """Bangun frame Ethernet EtherType 0x8033 SADP inquiry (80 byte) ala BuildSADPPacket."""
    src_mac_b = _mac_to_bytes(src_mac)
    dst_mac_b = b"\xff" * 6
    try:
        src_ip_b = ipaddress.IPv4Address(src_ip or "0.0.0.0").packed
    except ipaddress.AddressValueError:
        src_ip_b = b"\x00\x00\x00\x00"
    seq_val = int(seq if seq is not None else int(time.time()) & 0xFFFFFFFF)

    eth_hdr = dst_mac_b + src_mac_b + struct.pack("!H", SADP_L2_ETHERTYPE)
    # SADP payload = 0x42 (66) byte: 38 byte header + 28 byte zeroed padding
    sadp_zeroed = (
        SADP_L2_MAGIC
        + struct.pack("!IBBBB", seq_val, SADP_L2_HLEN, SADP_L2_PLEN, SADP_L2_OP_INQUIRY, 0)
        + b"\x00\x00"
        + src_mac_b
        + src_ip_b
        + dst_mac_b
        + b"\x00" * 4
        + b"\x00" * 4
        + b"\x00" * 28
    )
    cksum = sadp_l2_checksum(sadp_zeroed)
    sadp_signed = sadp_zeroed[:12] + struct.pack("!H", cksum) + sadp_zeroed[14:]
    return eth_hdr + sadp_signed


def parse_sadp_l2_packet(raw_frame: bytes) -> Optional[SadpDeviceRecord]:
    """Parse frame Ethernet EtherType 0x8033 balasan perangkat Hikvision L2 SADP."""
    if len(raw_frame) < 14 + 0x42:
        return None
    eth_type = struct.unpack_from("!H", raw_frame, 12)[0]
    if eth_type != SADP_L2_ETHERTYPE:
        return None
    if raw_frame[14] != 0x21:
        return None

    sadp_len = max(0x42, min(len(raw_frame) - 14, raw_frame[17] if raw_frame[17] >= 0x42 else 0x42))
    op1 = raw_frame[0x18]
    if op1 == SADP_L2_OP_INQUIRY:
        return None
    if op1 not in (SADP_L2_OP_INQUIRY_RESP, SADP_L2_OP_UPDATE_RESP, SADP_L2_OP_ACTIVATE_RESP):
        return None

    stored_cksum = struct.unpack_from("!H", raw_frame, 0x1A)[0]
    sadp_slice = bytearray(raw_frame[14 : 14 + sadp_len])
    sadp_slice[12:14] = b"\x00\x00"
    if sadp_l2_checksum(bytes(sadp_slice)) != stored_cksum:
        return None

    dev_mac = ":".join(f"{b:02X}" for b in raw_frame[0x1C:0x22])
    if dev_mac == "00:00:00:00:00:00":
        dev_mac = ":".join(f"{b:02X}" for b in raw_frame[6:12])
    dev_ip = str(ipaddress.IPv4Address(raw_frame[0x22:0x26]))

    def _cstr(start: int, length: int) -> str:
        if len(raw_frame) < start + length:
            return "-"
        raw_s = raw_frame[start : start + length].split(b"\x00", 1)[0]
        return raw_s.decode("utf-8", errors="ignore").strip() or "-"

    serial = "-"
    dev_type_str = "-"
    cmd_port = "-"
    chan_no = "-"
    hw_ver = "-"
    fw_ver = "-"
    dsp_ver = "-"
    mask_str = "-"
    gw_str = "-"
    http_port = "-"
    activated_str = ""
    dhcp_str = "-"
    boot_str = "-"

    if len(raw_frame) >= 0x104:
        serial = _cstr(0x34, 48)
        dev_type_code, cmd_port_n, chan_n, _enc_cnt = struct.unpack_from("!4I", raw_frame, 0x64)
        dev_type_str = str(dev_type_code)
        hw_ver = _cstr(0x74, 48)
        fw_ver = _cstr(0xA4, 48)
        dsp_ver = _cstr(0xD4, 48)
        cmd_port = str(cmd_port_n) if cmd_port_n else "-"
        chan_no = str(chan_n) if chan_n else "-"
        model_name = L2_DEVTYPE_MAP.get(dev_type_code, hw_ver if hw_ver != "-" else f"Hikvision-0x{dev_type_code:04X}")
    else:
        model_name = "Hikvision L2 Device"

    if len(raw_frame) >= 0x158:
        try:
            mask_str = str(ipaddress.IPv4Address(raw_frame[0x108:0x10C]))
            gw_str = str(ipaddress.IPv4Address(raw_frame[0x130:0x134]))
        except ipaddress.AddressValueError:
            pass
        dhcp_flag = raw_frame[0x12C]
        dhcp_str = "true" if dhcp_flag else "false"
        http_p = struct.unpack_from("!H", raw_frame, 0x148)[0]
        if http_p:
            http_port = str(http_p)
        act_flag = raw_frame[0x150]
        activated_str = "true" if act_flag else "false"
        boot_epoch = struct.unpack_from("!I", raw_frame, 0x154)[0]
        if boot_epoch:
            boot_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(boot_epoch))

    status_label = "Belum Aktivasi" if activated_str == "false" else ("Aktif" if activated_str == "true" else "-")
    return SadpDeviceRecord(
        ip=dev_ip,
        mac=dev_mac,
        vendor="Hikvision SADP L2",
        protocol_channel="SADP-L2-0x8033",
        model=model_name,
        device_type=dev_type_str,
        serial=serial,
        firmware=fw_ver,
        dsp_version=dsp_ver,
        boot_time=boot_str,
        ipv4_mask=mask_str,
        ipv4_gateway=gw_str,
        dhcp=dhcp_str,
        command_port=cmd_port,
        http_port=http_port,
        channel_no=chan_no,
        activated=activated_str,
        status=status_label,
    )


def build_sadp_xml_probes() -> list[tuple[str, int, bytes, str]]:
    """Bangun 3 varian packet XML SADP probe untuk multi-kanal (v1, ResponseMode=2, inquiry_v32)."""
    uid1 = str(uuid.uuid4()).upper()
    uid2 = str(uuid.uuid4()).upper()
    uid3 = str(uuid.uuid4()).upper()
    uid4 = str(uuid.uuid4()).upper()
    p_std = f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid1}</Uuid><Types>inquiry</Types></Probe>'.encode("utf-8")
    p_resp2 = (
        f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid2}</Uuid>'
        f"<Types>inquiry</Types><ResponseMode>2</ResponseMode></Probe>"
    ).encode("utf-8")
    p_v32 = f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid3}</Uuid><Types>inquiry_v32</Types></Probe>'.encode("utf-8")
    p_v6 = f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid4}</Uuid><Types>inquiry</Types></Probe>'.encode("utf-8")
    return [
        (SADP_MULTICAST_V4, SADP_PORT, p_std, "SADP-Mcast-37020"),
        (SADP_MULTICAST_V4, SADP_PORT, p_resp2, "SADP-Mcast-37020"),
        ("255.255.255.255", SADP_PORT, p_std, "SADP-Bcast-37020"),
        (SADP_LOCAL_MULTICAST_V4, SADP_LOCAL_PORT, p_v32, "SADP-Local-47020"),
        (SADP_MULTICAST_V6, SADP_PORT, p_v6, "SADP-IPv6-FF02"),
    ]


def _clean_xml_text(raw: bytes) -> str:
    """Dekode payload XML SADP dan buang karakter kontrol non-XML."""
    text = raw.decode("utf-8", errors="ignore")
    if "encoding=" in text[:120].lower() and ("gb2312" in text[:120].lower() or "gbk" in text[:120].lower()):
        try:
            text = raw.decode("gb18030", errors="ignore")
        except LookupError:
            pass
    text = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", text).strip()
    return text


def parse_sadp_xml_device(
    raw: bytes,
    src_ip: str,
    channel: str = "SADP-Mcast-37020",
) -> Optional[SadpDeviceRecord]:
    """Parse payload XML respons Hikvision SADP lengkap dengan 28+ field."""
    text = _clean_xml_text(raw)
    if "<" not in text:
        return None
    if "<Types>inquiry" in text and "<DeviceSN>" not in text and "<IPv4Address>" not in text and "<MAC>" not in text:
        return None

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    fields: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if elem.text and elem.text.strip():
            fields.setdefault(tag, elem.text.strip())

    # Abaikan paket balasan exchange/update murni tanpa metadata perangkat kecuali untuk parser command
    if not any(
        fields.get(k)
        for k in (
            "DeviceSN",
            "DeviceDescription",
            "DeviceType",
            "IPv4Address",
            "MAC",
            "SoftwareVersion",
            "Activated",
        )
    ):
        return None

    ip = fields.get("IPv4Address") or src_ip
    mac = normalize_mac(fields.get("MAC", ""))
    activated = fields.get("Activated", "")
    act_low = activated.strip().lower()
    if act_low == "false":
        status = "Belum Aktivasi"
    elif act_low == "true":
        status = "Aktif"
    else:
        status = "-"

    dhcp_val = fields.get("IPv4DHCP") or fields.get("DHCP") or "-"
    dev_lock = fields.get("DeviceLock") or fields.get("Verified") or "-"
    cmd_port = fields.get("CommandPort") or fields.get("Port") or "-"
    sdk_tls = fields.get("SDKOverTLSPort") or fields.get("EnhancedSDKServicePort") or "-"

    return SadpDeviceRecord(
        ip=ip,
        mac=mac,
        vendor="Hikvision SADP",
        protocol_channel=channel,
        model=fields.get("DeviceDescription") or fields.get("DeviceType") or "-",
        device_type=fields.get("DeviceType") or "-",
        serial=fields.get("DeviceSN") or "-",
        firmware=fields.get("SoftwareVersion") or "-",
        dsp_version=fields.get("DSPVersion") or "-",
        boot_time=fields.get("BootTime") or "-",
        ipv4_mask=fields.get("IPv4SubnetMask") or fields.get("IPv4Mask") or "-",
        ipv4_gateway=fields.get("IPv4Gateway") or "-",
        dhcp=dhcp_val,
        command_port=cmd_port,
        http_port=fields.get("HttpPort") or fields.get("HTTPPort") or "-",
        https_port=fields.get("HttpsPort") or fields.get("HTTPSPort") or "-",
        enhanced_sdk_port=sdk_tls,
        ipv6_address=fields.get("IPv6Address") or "-",
        ipv6_gateway=fields.get("IPv6Gateway") or "-",
        ipv6_mask_len=fields.get("IPv6MaskLen") or "-",
        channel_no=fields.get("AnalogChannelNum") or fields.get("ChannelNo") or "-",
        activated=activated,
        verified=dev_lock,
        hc_platform=fields.get("SupportHCPlatform") or fields.get("HCPlatform") or "-",
        hc_platform_enable=fields.get("HCPlatformEnable") or "-",
        ezviz_bind=fields.get("EZVIZBindStatus") or "-",
        salt=fields.get("Salt") or "",
        salt2=fields.get("Salt2") or "",
        security_version=fields.get("SecurityVersion") or "",
        pwd_reset_ability=fields.get("PasswordResetAbility") or "",
        status=status,
        raw_fields=fields,
    )


def parse_sadp_response(raw: bytes, src_ip: str) -> Optional[dict[str, Any]]:
    """Parser kompatibel untuk integrasi tabel vendor SADP."""
    rec = parse_sadp_xml_device(raw, src_ip)
    if rec is None:
        return None
    return rec.to_vendor_dict()


def _create_sadp_udp_socket(
    iface: InterfaceInfo,
    mcast_group: Optional[str] = None,
    bind_port: int = 0,
    ipv6: bool = False,
) -> Optional[socket.socket]:
    """Buat UDP socket IPv4 atau IPv6 dengan opsi SO_BINDTODEVICE dan join multicast jika diminta."""
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    except OSError:
        return None

    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        if hasattr(socket, "SO_BINDTODEVICE"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.name.encode("utf-8"))
            except OSError:
                pass

        if ipv6:
            sock.bind(("::", bind_port))
            if iface.name:
                try:
                    if_idx = socket.if_nametoindex(iface.name)
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, if_idx)
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 4)
                    if mcast_group:
                        mreq6 = socket.inet_pton(socket.AF_INET6, mcast_group) + struct.pack("@I", if_idx)
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq6)
                except OSError:
                    pass
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
            bind_ip = iface.primary_ip or "0.0.0.0"
            try:
                sock.bind(("0.0.0.0", bind_port))
            except OSError:
                sock.bind(("0.0.0.0", 0))
            if iface.primary_ip:
                try:
                    sock.setsockopt(
                        socket.IPPROTO_IP,
                        socket.IP_MULTICAST_IF,
                        socket.inet_aton(iface.primary_ip),
                    )
                except OSError:
                    pass
            if mcast_group:
                try:
                    if_ip = bind_ip if bind_ip != "0.0.0.0" else "0.0.0.0"
                    mreq4 = socket.inet_aton(mcast_group) + socket.inet_aton(if_ip)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq4)
                except OSError:
                    pass
    except OSError:
        sock.close()
        return None
    return sock


def _open_l2_sadp_socket(iface_name: str) -> Optional[socket.socket]:
    """Buka raw AF_PACKET EtherType 0x8033 socket bila diizinkan (root / CAP_NET_RAW)."""
    if not hasattr(socket, "AF_PACKET"):
        return None
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(SADP_L2_ETHERTYPE))
        sock.bind((iface_name, SADP_L2_ETHERTYPE))
        sock.setblocking(False)
        return sock
    except OSError:
        return None


def discover_sadp_multichannel(
    iface: InterfaceInfo,
    listen_sec: int = 4,
    dahua_parser: Optional[Callable[[bytes, str], Optional[dict[str, Any]]]] = None,
    dahua_probe: Optional[bytes] = None,
    dahua_port: int = 37810,
) -> tuple[list[SadpDeviceRecord], list[dict[str, Any]], dict[str, str]]:
    """Jalankan discovery SADP paralel 4-kanal + Dahua DHDiscover.

    Mengembalikan (sadp_devices, dahua_dicts, channel_status_summary).
    """
    sadp_map: dict[str, SadpDeviceRecord] = {}
    dahua_map: dict[tuple[str, str], dict[str, Any]] = {}
    ch_status: dict[str, str] = {
        "SADP-Mcast-37020": "Aktif",
        "SADP-Local-47020": "Aktif",
        "SADP-IPv6-FF02": "Tidak tersedia",
        "SADP-L2-0x8033": "Tidak aktif (butuh root/CAP_NET_RAW)",
    }

    sock_mcast = _create_sadp_udp_socket(iface, SADP_MULTICAST_V4, bind_port=SADP_PORT, ipv6=False)
    sock_local = _create_sadp_udp_socket(iface, SADP_LOCAL_MULTICAST_V4, bind_port=SADP_LOCAL_PORT, ipv6=False)
    sock_ephemeral = _create_sadp_udp_socket(iface, None, bind_port=0, ipv6=False)
    sock_v6 = _create_sadp_udp_socket(iface, SADP_MULTICAST_V6, bind_port=SADP_PORT, ipv6=True)
    if sock_v6 is None:
        sock_v6 = _create_sadp_udp_socket(iface, SADP_MULTICAST_V6, bind_port=0, ipv6=True)
    if sock_v6 is not None:
        ch_status["SADP-IPv6-FF02"] = "Aktif"

    sock_dahua = _create_sadp_udp_socket(iface, None, bind_port=0, ipv6=False) if dahua_probe else None
    sock_l2 = _open_l2_sadp_socket(iface.name)
    if sock_l2 is not None:
        ch_status["SADP-L2-0x8033"] = "Aktif"

    udp_socks = [s for s in (sock_mcast, sock_local, sock_ephemeral, sock_v6, sock_dahua) if s is not None]
    all_socks = udp_socks + ([sock_l2] if sock_l2 is not None else [])
    tx_v4_sock = sock_mcast or sock_ephemeral or sock_local

    try:
        if not all_socks:
            return [], [], ch_status

        l2_frame = (
            build_sadp_l2_inquiry(iface.mac or "00:00:00:00:00:00", iface.primary_ip or "0.0.0.0")
            if sock_l2 is not None
            else None
        )

        # Kirim 2 gelombang inquiry (t=0 dan t=half) untuk mengakomodasi perangkat lambat
        for _wave in range(2):
            probes = build_sadp_xml_probes()
            for host, port, payload, _ch_label in probes:
                if ":" in host:
                    if sock_v6 is not None:
                        try:
                            if_idx = socket.if_nametoindex(iface.name) if iface.name else 0
                            sock_v6.sendto(payload, (host, port, 0, if_idx))
                        except OSError:
                            pass
                elif port == SADP_LOCAL_PORT:
                    for sender in (sock_local, sock_ephemeral):
                        if sender is not None:
                            try:
                                sender.sendto(payload, (host, port))
                            except OSError:
                                pass
                else:
                    if tx_v4_sock is not None:
                        try:
                            tx_v4_sock.sendto(payload, (host, port))
                        except OSError:
                            pass
                    if sock_ephemeral is not None and sock_ephemeral is not tx_v4_sock:
                        try:
                            sock_ephemeral.sendto(payload, (host, port))
                        except OSError:
                            pass

            if sock_l2 is not None and l2_frame is not None:
                try:
                    sock_l2.send(l2_frame)
                except OSError:
                    pass

            if sock_dahua is not None and dahua_probe is not None:
                for target in ((SADP_MULTICAST_V4, dahua_port), ("255.255.255.255", dahua_port)):
                    try:
                        sock_dahua.sendto(dahua_probe, target)
                    except OSError:
                        pass

            deadline = time.monotonic() + (max(2, listen_sec) / 2.0)
            while time.monotonic() < deadline:
                readable, _, _ = select.select(all_socks, [], [], 0.25)
                for s in readable:
                    try:
                        if s is sock_l2:
                            frame = s.recv(4096)
                            rec = parse_sadp_l2_packet(frame)
                            if rec:
                                dev_key = rec.mac or rec.ip
                                sadp_map[dev_key] = (
                                    merge_sadp_records(sadp_map[dev_key], rec) if dev_key in sadp_map else rec
                                )
                            continue

                        data, addr = s.recvfrom(65535)
                    except OSError:
                        continue

                    sender_ip = addr[0].split("%", 1)[0]
                    if s is sock_dahua and dahua_parser is not None:
                        parsed_dahua = dahua_parser(data, sender_ip)
                        if parsed_dahua:
                            dkey = (parsed_dahua["ip"], parsed_dahua["mac"] or parsed_dahua["vendor"])
                            dahua_map[dkey] = parsed_dahua
                        continue

                    ch_name = "SADP-Mcast-37020"
                    if s is sock_local:
                        ch_name = "SADP-Local-47020"
                    elif s is sock_v6:
                        ch_name = "SADP-IPv6-FF02"

                    rec = parse_sadp_xml_device(data, sender_ip, channel=ch_name)
                    if rec:
                        dev_key = rec.mac or rec.ip
                        sadp_map[dev_key] = (
                            merge_sadp_records(sadp_map[dev_key], rec) if dev_key in sadp_map else rec
                        )
                    elif dahua_parser is not None:
                        parsed_dahua = dahua_parser(data, sender_ip)
                        if parsed_dahua:
                            dkey = (parsed_dahua["ip"], parsed_dahua["mac"] or parsed_dahua["vendor"])
                            dahua_map[dkey] = parsed_dahua
    finally:
        for s in all_socks:
            try:
                s.close()
            except OSError:
                pass

    sadp_list = sorted(sadp_map.values(), key=lambda r: ip_sort_key(r.ip))
    dahua_list = sorted(dahua_map.values(), key=lambda d: ip_sort_key(d["ip"]))
    return sadp_list, dahua_list, ch_status


def _http_isapi_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 2.5,
) -> tuple[int, str, dict[str, str]]:
    """Kirim request HTTP/HTTPS ISAPI opsional HTTP Digest Auth secara ringkas."""
    ssl_ctx = ssl._create_unverified_context()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ssl_ctx)]
    if username is not None and password is not None:
        mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        mgr.add_password(None, url, username, password)
        handlers.append(urllib.request.HTTPDigestAuthHandler(mgr))
    opener = urllib.request.build_opener(*handlers)

    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)

    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), raw.decode("utf-8", errors="ignore"), hdrs
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read().decode("utf-8", errors="ignore") if exc.fp else ""
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            return int(exc.code), err_body, hdrs
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
        return 0, "", {}


def parse_isapi_probe_responses(
    ip: str,
    port: int,
    activate_status_xml: str = "",
    session_cap_xml: str = "",
    device_info_xml: str = "",
) -> Optional[SadpDeviceRecord]:
    """Parse payload XML dari /SDK/activateStatus, sessionLogin/capabilities, atau deviceInfo."""
    fields: dict[str, str] = {}
    matched = False
    for xml_text in (activate_status_xml, session_cap_xml, device_info_xml):
        cleaned = xml_text.strip()
        if not cleaned or "<" not in cleaned:
            continue
        try:
            root = ET.fromstring(cleaned)
        except ET.ParseError:
            continue
        matched = True
        for elem in root.iter():
            tag = elem.tag.split("}", 1)[-1]
            if elem.text and elem.text.strip():
                fields.setdefault(tag, elem.text.strip())

    if not matched:
        return None

    activated = fields.get("Activated") or fields.get("activated") or ""
    act_low = activated.lower()
    if act_low == "false":
        status = "Belum Aktivasi"
    elif act_low == "true":
        status = "Aktif"
    elif "SessionLoginCap" in session_cap_xml or "sessionID" in fields:
        status = "Aktif"
        activated = "true"
    else:
        status = "-"

    scheme_https = port in (443, 8443)
    return SadpDeviceRecord(
        ip=ip,
        mac=normalize_mac(fields.get("macAddress", "")),
        vendor="Hikvision ISAPI (Probe)",
        protocol_channel=f"ISAPI-Probe:{port}",
        model=fields.get("model") or fields.get("deviceName") or "-",
        device_type=fields.get("deviceType") or "-",
        serial=fields.get("serialNumber") or "-",
        firmware=fields.get("firmwareVersion") or "-",
        http_port=str(port) if not scheme_https else "-",
        https_port=str(port) if scheme_https else "-",
        activated=activated,
        salt=fields.get("salt") or "",
        status=status,
        raw_fields=fields,
    )


def probe_hikvision_http_host(
    ip: str,
    ports: tuple[int, ...] = CROSS_SUBNET_DEFAULT_PORTS,
    timeout: float = 1.2,
) -> Optional[SadpDeviceRecord]:
    """Lakukan active probe lintas-subnet ke port 80/443/8000/8443 (/SDK/activateStatus & ISAPI)."""
    open_ports: list[int] = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
        except OSError:
            pass
        finally:
            sock.close()

    if not open_ports:
        return None

    web_ports = [p for p in open_ports if p in (80, 443, 8443)]
    for port in web_ports:
        scheme = "https" if port in (443, 8443) else "http"
        base = f"{scheme}://{ip}:{port}"
        st1, body1, _ = _http_isapi_request(
            f"{base}/SDK/activateStatus",
            method="POST",
            body=b"",
            headers={"Content-Type": "application/xml"},
            timeout=timeout + 0.8,
        )
        st2, body2, hdr2 = _http_isapi_request(
            f"{base}/ISAPI/Security/sessionLogin/capabilities?username=admin",
            method="GET",
            timeout=timeout + 0.8,
        )
        rec = parse_isapi_probe_responses(
            ip,
            port,
            activate_status_xml=body1 if st1 == 200 else "",
            session_cap_xml=body2 if st2 in (200, 401) else "",
        )
        if rec:
            if 8000 in open_ports:
                rec.command_port = "8000"
            return rec

        server_hdr = hdr2.get("server", "").lower()
        if "hikvision" in server_hdr or "webserver" in server_hdr or "app-webs" in server_hdr:
            return SadpDeviceRecord(
                ip=ip,
                vendor="Hikvision Web (Probe)",
                protocol_channel=f"HTTP-Probe:{port}",
                command_port="8000" if 8000 in open_ports else "-",
                http_port=str(port) if scheme == "http" else "-",
                https_port=str(port) if scheme == "https" else "-",
                status="Aktif" if st2 == 401 else "-",
            )

    if 8000 in open_ports:
        return SadpDeviceRecord(
            ip=ip,
            vendor="Hikvision SDK Port 8000 (Probe)",
            protocol_channel="TCP-Probe:8000",
            command_port="8000",
            status="-",
        )
    return None


def probe_cross_subnet_hosts(
    targets: list[str],
    ports: tuple[int, ...] = CROSS_SUBNET_DEFAULT_PORTS,
    timeout: float = 1.0,
    max_workers: int = 24,
) -> list[SadpDeviceRecord]:
    """Scan daftar IP lintas-subnet (CProbe) untuk mencari perangkat Hikvision."""
    found: list[SadpDeviceRecord] = []
    workers = max(1, min(max_workers, len(targets) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_hikvision_http_host, ip, ports, timeout): ip for ip in targets}
        for fut in as_completed(futures):
            try:
                rec = fut.result()
            except Exception:
                continue
            if rec is not None:
                found.append(rec)
    return sorted(found, key=lambda r: ip_sort_key(r.ip))


def validate_hikvision_password(password: str) -> tuple[bool, str]:
    """Validasi kekuatan password Hikvision (8-16 karakter, min. 2 kelas karakter, bukan pola lemah)."""
    if not (8 <= len(password) <= 16):
        return False, "Password harus terdiri dari 8 sampai 16 karakter."
    if any(ord(c) < 32 or ord(c) > 126 for c in password):
        return False, "Password harus menggunakan karakter ASCII yang valid (tanpa karakter kontrol/non-ASCII)."
    if password.lower() in WEAK_HIKVISION_PASSWORDS:
        return False, "Password terlalu umum/lemah dan ditolak kebijakan keamanan Hikvision."

    classes = sum(
        [
            any("a" <= c <= "z" for c in password),
            any("A" <= c <= "Z" for c in password),
            any("0" <= c <= "9" for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 2:
        return False, "Password wajib menggabungkan minimal 2 jenis karakter (huruf besar, huruf kecil, angka, simbol)."
    return True, "Password memenuhi standar keamanan Hikvision."


# ===================== Kriptografi & Builder XML SADP Resmi (via OpenSSL CLI) =====================


def require_openssl() -> bool:
    """Pastikan binary CLI `openssl` tersedia untuk protokol SADP terenkripsi."""
    if shutil.which("openssl"):
        return True
    show_warning(
        "Binary `openssl` tidak ditemukan di sistem. Jalankan `sudo pacman -S openssl` di Arch Linux "
        "untuk mengaktifkan pertukaran kunci RSA/AES SADP multicast.",
        title="OpenSSL Tidak Ditemukan",
    )
    return False


def _run_openssl(args: list[str], stdin_data: bytes = b"") -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin_data,
        capture_output=True,
        check=True,
        timeout=8,
    )
    return proc.stdout


def generate_rsa_keypair_der_b64(bits: int = 1024) -> tuple[bytes, str]:
    """Buat pasangan kunci RSA (PEM private key, Base64 SubjectPublicKeyInfo DER) memakai OpenSSL CLI."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = f"{tmpdir}/priv.pem"
        pub_path = f"{tmpdir}/pub.der"
        subprocess.run(
            ["openssl", "genrsa", "-out", priv_path, str(bits)],
            capture_output=True,
            check=True,
            timeout=10,
        )
        subprocess.run(
            ["openssl", "rsa", "-in", priv_path, "-pubout", "-outform", "DER", "-out", pub_path],
            capture_output=True,
            check=True,
            timeout=10,
        )
        priv_pem = open(priv_path, "rb").read()
        pub_der = open(pub_path, "rb").read()
    return priv_pem, base64.b64encode(pub_der).decode("ascii")


def rsa_decrypt_pkcs1_b64(priv_pem: bytes, cipher_b64: str) -> bytes:
    """Dekripsi respons RSA PKCS#1 Base64 dari perangkat (`exchangecode`)."""
    import tempfile

    raw_cipher = base64.b64decode(cipher_b64.strip())
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = f"{tmpdir}/priv.pem"
        with open(priv_path, "wb") as fp:
            fp.write(priv_pem)
        return _run_openssl(
            ["pkeyutl", "-decrypt", "-inkey", priv_path, "-pkeyopt", "rsa_padding_mode:pkcs1"],
            stdin_data=raw_cipher,
        )


def aes_128_ecb_encrypt_bytes(key_16: bytes, plaintext_32: bytes) -> bytes:
    """Enkripsi blok kelipatan 16 byte memakai AES-128-ECB tanpa padding (`EncryptPWByRandomStr`)."""
    return _run_openssl(
        ["enc", "-aes-128-ecb", "-K", key_16[:16].hex(), "-nopad"],
        stdin_data=plaintext_32,
    )


def aes_128_cbc_encrypt_bytes(key_16: bytes, iv_16: bytes, plaintext: bytes) -> bytes:
    """Enkripsi payload dengan AES-128-CBC (PKCS#7 padding) via OpenSSL CLI (`EncryptConfig_V31`)."""
    return _run_openssl(
        ["enc", "-aes-128-cbc", "-K", key_16[:16].hex(), "-iv", iv_16[:16].hex()],
        stdin_data=plaintext,
    )


def _format_sadp_wire_mac(mac: str, raw_fields: Optional[dict[str, str]] = None) -> str:
    """Format MAC kabel SADP XML (utamakan format mentah perangkat mis. 28-57-be-12-34-56)."""
    if raw_fields and raw_fields.get("MAC"):
        return raw_fields["MAC"].strip()
    norm = normalize_mac(mac)
    return norm.lower().replace(":", "-") if norm else mac


def build_exchangecode_xml(mac: str, pub_der_b64: str, v31: bool = False) -> bytes:
    """Bangun packet XML SADP `exchangecode` / `exchangecode_v31`."""
    uid = str(uuid.uuid4()).upper()
    tp = "exchangecode_v31" if v31 else "exchangecode"
    return (
        f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid}</Uuid>'
        f"<MAC>{_xml_escape(mac)}</MAC><Types>{tp}</Types><Code>{_xml_escape(pub_der_b64)}</Code></Probe>"
    ).encode("utf-8")


def encrypt_sadp_activate_password(random_bytes: bytes, new_password: str, iv_16: Optional[bytes] = None) -> str:
    """Enkripsi password aktivasi mengikuti algoritma Sadp.dll (`EncryptPWByRandomStr` / `_V31`)."""
    rand16 = random_bytes[:16].ljust(16, b"\x00")
    pw_raw = new_password.encode("utf-8")[:16].ljust(16, b"\x00")
    if iv_16 is None:
        cipher = aes_128_ecb_encrypt_bytes(rand16, rand16 + pw_raw)
    else:
        cipher = aes_128_cbc_encrypt_bytes(rand16, iv_16[:16], rand16 + pw_raw)
    return base64.b64encode(cipher).decode("ascii")


def build_sadp_activate_xml(
    mac: str,
    encrypted_password_b64: str,
    iv_b64: Optional[str] = None,
) -> bytes:
    """Bangun packet XML SADP `activate` / `activate_v31`."""
    uid = str(uuid.uuid4()).upper()
    if iv_b64:
        return (
            f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid}</Uuid>'
            f"<MAC>{_xml_escape(mac)}</MAC><Types>activate_v31</Types>"
            f"<Password>{_xml_escape(encrypted_password_b64)}</Password>"
            f"<Iv>{_xml_escape(iv_b64)}</Iv></Probe>"
        ).encode("utf-8")
    return (
        f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid}</Uuid>'
        f"<MAC>{_xml_escape(mac)}</MAC><Types>activate</Types>"
        f"<Password>{_xml_escape(encrypted_password_b64)}</Password></Probe>"
    ).encode("utf-8")


def compute_sadp_password_token(
    password: str,
    salt: str = "",
    username: str = "admin",
) -> tuple[str, bool]:
    """Hitung token `<Password>` untuk perintah SADP `update` (MD5 legacy atau salted SHA-256)."""
    if salt:
        # DigestPassword SHA256(username + salt + password) sesuai Helper_180065bf0
        sha_hex = hashlib.sha256((username + salt + password).encode("utf-8")).hexdigest().encode("ascii")
        key16 = sha_hex[:16]
        if shutil.which("openssl"):
            plain_blk = sha_hex[:16] + b";" + password.encode("utf-8")
            pad_len = (-len(plain_blk)) % 16
            cipher = aes_128_ecb_encrypt_bytes(key16, plain_blk + b"\x00" * pad_len)
            return base64.b64encode(cipher).decode("ascii"), True
        return base64.b64encode(sha_hex[:16]).decode("ascii"), True

    md5_raw = hashlib.md5(password.encode("utf-8")).digest()
    return base64.b64encode(md5_raw).decode("ascii"), False


def build_sadp_update_xml(
    mac: str,
    password_token_b64: str,
    *,
    b_salt: bool = False,
    ipv4_address: str,
    ipv4_mask: str,
    ipv4_gateway: str,
    command_port: int = 8000,
    http_port: int = 80,
    dhcp: bool = False,
    ipv6_address: str = "::",
    ipv6_gateway: str = "::",
    ipv6_mask_len: int = 0,
) -> bytes:
    """Bangun packet XML SADP `<Types>update</Types>` untuk ubah parameter jaringan perangkat."""
    uid = str(uuid.uuid4()).upper()
    pw_attr = ' bSalt="true"' if b_salt else ""
    dhcp_str = "true" if dhcp else "false"
    return (
        f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{uid}</Uuid>'
        f"<Types>update</Types><PWErrorParse>true</PWErrorParse>"
        f"<MAC>{_xml_escape(mac)}</MAC>"
        f"<Password{pw_attr}>{_xml_escape(password_token_b64)}</Password>"
        f"<IPv4Address>{_xml_escape(ipv4_address)}</IPv4Address>"
        f"<CommandPort>{int(command_port)}</CommandPort>"
        f"<IPv4SubnetMask>{_xml_escape(ipv4_mask)}</IPv4SubnetMask>"
        f"<IPv4Gateway>{_xml_escape(ipv4_gateway)}</IPv4Gateway>"
        f"<IPv6Address>{_xml_escape(ipv6_address or '::')}</IPv6Address>"
        f"<IPv6Gateway>{_xml_escape(ipv6_gateway or '::')}</IPv6Gateway>"
        f"<IPv6MaskLen>{int(ipv6_mask_len)}</IPv6MaskLen>"
        f"<DHCP>{dhcp_str}</DHCP>"
        f"<HttpPort>{int(http_port)}</HttpPort></Probe>"
    ).encode("utf-8")


def _send_sadp_transaction(
    iface: InterfaceInfo,
    payload: bytes,
    target_mac: str,
    timeout: float = 3.0,
) -> dict[str, str]:
    """Kirim frame XML SADP multicast 239.255.255.250:37020 dan tunggu balasan tag XML dari MAC terkait."""
    sock = _create_sadp_udp_socket(iface, SADP_MULTICAST_V4, bind_port=SADP_PORT, ipv6=False)
    if sock is None:
        return {}
    norm_target = normalize_mac(target_mac)
    result_fields: dict[str, str] = {}
    try:
        for _ in range(2):
            try:
                sock.sendto(payload, (SADP_MULTICAST_V4, SADP_PORT))
            except OSError:
                break
            deadline = time.monotonic() + (timeout / 2.0)
            while time.monotonic() < deadline:
                readable, _, _ = select.select([sock], [], [], 0.2)
                if not readable:
                    continue
                try:
                    data, _ = sock.recvfrom(65535)
                except OSError:
                    continue
                text = _clean_xml_text(data)
                if "<" not in text:
                    continue
                try:
                    root = ET.fromstring(text)
                except ET.ParseError:
                    continue
                parsed = {elem.tag.split("}", 1)[-1]: (elem.text or "").strip() for elem in root.iter()}
                resp_mac = normalize_mac(parsed.get("MAC", ""))
                # Abaikan echo permintaan sendiri
                if parsed.get("Types") in {"exchangecode", "exchangecode_v31", "activate", "activate_v31", "update"}:
                    continue
                if norm_target and resp_mac and resp_mac != norm_target:
                    continue
                if parsed:
                    return parsed
    finally:
        sock.close()
    return result_fields


def activate_hikvision_device(
    iface: InterfaceInfo,
    device: SadpDeviceRecord,
    new_password: str,
) -> tuple[bool, str]:
    """Aktivasi kamera Hikvision baru menggunakan password pilihan teknisi (SADP XML + fallback ISAPI)."""
    ok_pw, msg_pw = validate_hikvision_password(new_password)
    if not ok_pw:
        return False, msg_pw
    if device.is_activated is True:
        return False, "Perangkat sudah dalam status aktif."

    # 1. Jalur Utama: SADP Multicast ExchangeCode + Activate (bekerja lintas subnet di L2)
    wire_mac = _format_sadp_wire_mac(device.mac, device.raw_fields)
    if device.mac and require_openssl():
        try:
            use_v31 = bool(device.security_version) and any(c.isdigit() for c in device.security_version)
            priv_pem, pub_b64 = generate_rsa_keypair_der_b64(bits=2048 if use_v31 else 1024)
            ex_resp = _send_sadp_transaction(
                iface,
                build_exchangecode_xml(wire_mac, pub_b64, v31=use_v31),
                device.mac,
                timeout=3.5,
            )
            enc_rand_b64 = ex_resp.get("Code", "")
            if not enc_rand_b64 and use_v31:
                priv_pem, pub_b64 = generate_rsa_keypair_der_b64(bits=1024)
                use_v31 = False
                ex_resp = _send_sadp_transaction(
                    iface,
                    build_exchangecode_xml(wire_mac, pub_b64, v31=False),
                    device.mac,
                    timeout=3.5,
                )
                enc_rand_b64 = ex_resp.get("Code", "")

            if enc_rand_b64:
                rand_bytes = rsa_decrypt_pkcs1_b64(priv_pem, enc_rand_b64)
                iv_16 = os.urandom(16) if use_v31 else None
                enc_pw = encrypt_sadp_activate_password(rand_bytes, new_password, iv_16=iv_16)
                iv_b64 = base64.b64encode(iv_16).decode("ascii") if iv_16 else None
                act_resp = _send_sadp_transaction(
                    iface,
                    build_sadp_activate_xml(wire_mac, enc_pw, iv_b64=iv_b64),
                    device.mac,
                    timeout=3.5,
                )
                res_txt = (act_resp.get("Result") or act_resp.get("statusString") or "").lower()
                if res_txt in {"success", "ok", "true", "0"} or act_resp.get("Activated", "").lower() == "true":
                    return True, f"Aktivasi berhasil melalui SADP Multicast ({device.mac})."
                if act_resp:
                    err_desc = act_resp.get("Description") or act_resp.get("ErrorCode") or res_txt
                    return False, f"Perangkat menolak aktivasi SADP: {err_desc}"
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            sadp_err = str(exc)
        else:
            sadp_err = "Tidak ada respons konfirmasi aktivasi via SADP multicast."
    else:
        sadp_err = "MAC perangkat kosong atau OpenSSL tidak tersedia."

    # 2. Fallback ISAPI HTTP PUT /ISAPI/System/activate jika IP kamera terjangkau
    http_port = device.http_port if device.http_port.isdigit() else "80"
    isapi_url = f"http://{device.ip}:{http_port}/ISAPI/System/activate"
    isapi_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ActivateInfo version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        f"<password>{_xml_escape(new_password)}</password>"
        "</ActivateInfo>"
    ).encode("utf-8")
    code, resp_text, _ = _http_isapi_request(
        isapi_url,
        method="PUT",
        body=isapi_body,
        headers={"Content-Type": "application/xml"},
        timeout=3.5,
    )
    if code in (200, 201):
        return True, f"Aktivasi berhasil melalui ISAPI HTTP ({device.ip}:{http_port})."
    return False, f"Aktivasi gagal. SADP: {sadp_err}; ISAPI HTTP ({code}): {resp_text[:120] or 'unreachable'}"


def modify_hikvision_netparam(
    iface: InterfaceInfo,
    device: SadpDeviceRecord,
    current_password: str,
    *,
    new_ip: str,
    new_mask: str,
    new_gateway: str,
    command_port: int = 8000,
    http_port: int = 80,
    dhcp: bool = False,
    username: str = "admin",
) -> tuple[bool, str]:
    """Ubah parameter IP/Mask/Gateway/DHCP kamera Hikvision (mewajibkan password perangkat saat ini)."""
    if not current_password:
        return False, "Password perangkat saat ini wajib diisi."

    ipaddress.IPv4Address(new_ip)
    ipaddress.IPv4Address(new_mask)
    ipaddress.IPv4Address(new_gateway)

    # 1. Jalur SADP Multicast XML `update` (bekerja lintas subnet pada segmen Layer-2 yang sama)
    sadp_err = ""
    if device.mac:
        wire_mac = _format_sadp_wire_mac(device.mac, device.raw_fields)
        token_b64, b_salt = compute_sadp_password_token(current_password, salt=device.salt, username=username)
        upd_xml = build_sadp_update_xml(
            wire_mac,
            token_b64,
            b_salt=b_salt,
            ipv4_address=new_ip,
            ipv4_mask=new_mask,
            ipv4_gateway=new_gateway,
            command_port=command_port,
            http_port=http_port,
            dhcp=dhcp,
            ipv6_address=device.ipv6_address if device.ipv6_address != "-" else "::",
            ipv6_gateway=device.ipv6_gateway if device.ipv6_gateway != "-" else "::",
            ipv6_mask_len=int(device.ipv6_mask_len) if device.ipv6_mask_len.isdigit() else 0,
        )
        upd_resp = _send_sadp_transaction(iface, upd_xml, device.mac, timeout=4.0)
        res_txt = (upd_resp.get("Result") or upd_resp.get("statusString") or "").lower()
        if res_txt in {"success", "ok", "true", "0"}:
            return True, f"Parameter IP {new_ip}/{new_mask} berhasil diubah via SADP Multicast ({device.mac})."
        if upd_resp:
            err_msg = upd_resp.get("Description") or upd_resp.get("ErrorCode") or res_txt
            sadp_err = f"SADP menolak update: {err_msg}"
        else:
            sadp_err = "SADP Multicast tidak mendapat ACK (perangkat mungkin memakai security_v31 ketat)."

    # 2. Fallback / jalur alternatif resmi: ISAPI HTTP Digest PUT /ISAPI/System/Network/interfaces/1/ipAddress
    port_num = device.http_port if device.http_port.isdigit() else "80"
    addr_type = "dynamic" if dhcp else "static"
    url = f"http://{device.ip}:{port_num}/ISAPI/System/Network/interfaces/1/ipAddress"
    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<IPAddress version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        "<ipVersion>v4</ipVersion>"
        f"<addressingType>{addr_type}</addressingType>"
        f"<ipAddress>{_xml_escape(new_ip)}</ipAddress>"
        f"<subnetMask>{_xml_escape(new_mask)}</subnetMask>"
        f"<DefaultGateway><ipAddress>{_xml_escape(new_gateway)}</ipAddress></DefaultGateway>"
        "</IPAddress>"
    ).encode("utf-8")

    code, resp_text, _ = _http_isapi_request(
        url,
        method="PUT",
        body=xml_body,
        headers={"Content-Type": "application/xml"},
        username=username,
        password=current_password,
        timeout=4.0,
    )
    if code in (200, 201):
        return True, f"Parameter IP {new_ip}/{new_mask} berhasil diubah melalui ISAPI HTTP Digest."
    if code == 401:
        return False, f"Autentikasi ditolak (HTTP 401 Unauthorized — periksa password '{username}')."
    return False, f"Gagal mengubah IP. {sadp_err} | ISAPI ({code}): {resp_text[:120] or 'tidak terjangkau'}"


# ===================== Antarmuka Konsol & Inspektor 28-Field =====================


def _render_summary_table(
    sadp_devices: list[SadpDeviceRecord],
    dahua_devices: list[dict[str, Any]],
) -> None:
    """Tampilkan tabel ringkas seluruh perangkat SADP (plus Dahua bila ada)."""
    total = len(sadp_devices) + len(dahua_devices)
    table = Table(title=f"Hasil Discovery Vendor ({total} Perangkat)", box=box.ROUNDED)
    table.add_column("No", justify="right", style="cyan")
    table.add_column("Kanal", style="cyan")
    table.add_column("IP Address", style="bold green")
    table.add_column("Subnet / GW")
    table.add_column("Port (SDK/HTTP)")
    table.add_column("MAC")
    table.add_column("Model / Tipe")
    table.add_column("Serial Number")
    table.add_column("Firmware")
    table.add_column("Aktivasi", justify="center")

    idx = 1
    for rec in sadp_devices:
        act_styled = (
            f"[red]{rec.status}[/red]"
            if "Belum" in rec.status
            else (f"[green]{rec.status}[/green]" if rec.status == "Aktif" else "-")
        )
        net_col = f"{rec.ipv4_mask}\nGW: {rec.ipv4_gateway}" if rec.ipv4_mask != "-" else "-"
        port_col = f"{rec.command_port}/{rec.http_port}"
        table.add_row(
            str(idx),
            rec.protocol_channel,
            rec.ip,
            net_col,
            port_col,
            rec.mac or "-",
            rec.model,
            rec.serial,
            rec.firmware,
            act_styled,
        )
        idx += 1

    for d in dahua_devices:
        act_styled = (
            f"[red]{d['status']}[/red]"
            if "Belum" in d["status"]
            else (f"[green]{d['status']}[/green]" if d["status"] == "Aktif" else "-")
        )
        table.add_row(
            str(idx),
            "Dahua-37810",
            d["ip"],
            "-",
            "37777/-",
            d["mac"] or "-",
            d["model"],
            d["serial"],
            d["firmware"],
            act_styled,
        )
        idx += 1

    console.print()
    console.print(table)


def _render_device_detail_28(rec: SadpDeviceRecord) -> None:
    """Tampilkan seluruh 28+ field SADP perangkat ala ColumnConfig.xml dalam panel terstruktur."""
    detail = Table(title=f"Inspektor Detail Lengkap: {rec.ip} ({rec.mac or '-'})", box=box.ROUNDED)
    detail.add_column("No", justify="right", style="dim")
    detail.add_column("Atribut SADP", style="cyan")
    detail.add_column("Nilai Terdeteksi", style="bold white")

    rows_28 = [
        ("DeviceType", rec.device_type),
        ("DeviceDescription", rec.model),
        ("Activated / Status", f"{rec.activated or '-'} ({rec.status})"),
        ("Verified / DeviceLock", rec.verified),
        ("IPv4Address", rec.ip),
        ("CommandPort (SDK)", rec.command_port),
        ("EnhancedSDKServicePort (TLS)", rec.enhanced_sdk_port),
        ("SoftwareVersion", rec.firmware),
        ("IPv4Gateway", rec.ipv4_gateway),
        ("HttpPort", rec.http_port),
        ("HttpsPort", rec.https_port),
        ("DeviceSN (Serial Number)", rec.serial),
        ("IPv4SubnetMask", rec.ipv4_mask),
        ("MAC Address (OUI)", f"{rec.mac or '-'} ({lookup_oui_vendor(rec.mac) or '-'})"),
        ("ChannelNo (Analog/Enc)", rec.channel_no),
        ("DSPVersion", rec.dsp_version),
        ("BootTime (StartTime)", rec.boot_time),
        ("IPv6Address", rec.ipv6_address),
        ("IPv6Gateway", rec.ipv6_gateway),
        ("IPv6MaskLen", rec.ipv6_mask_len),
        ("IPv4DHCP / DHCP", rec.dhcp),
        ("SupportHCPlatform", rec.hc_platform),
        ("HCPlatformEnable", rec.hc_platform_enable),
        ("EZVIZBindStatus", rec.ezviz_bind),
        ("PasswordResetAbility", rec.pwd_reset_ability or "-"),
        ("SecurityVersion", rec.security_version or "-"),
        ("Salt / Salt2", "Tersedia" if rec.salt else "-"),
        ("Kanal Discovery", rec.protocol_channel),
    ]
    for idx, (label, val) in enumerate(rows_28, start=1):
        detail.add_row(str(idx), label, str(val or "-"))
    console.print()
    console.print(detail)


def _sync_session_cache(
    session: SessionState,
    sadp_devices: list[SadpDeviceRecord],
    dahua_devices: list[dict[str, Any]],
) -> None:
    """Sinkronkan hasil discovery SADP/Dahua ke cache host sesi."""
    hosts: list[HostRecord] = []
    for rec in sadp_devices:
        hosts.append(
            HostRecord(
                ip=rec.ip,
                mac=rec.mac,
                vendor=rec.vendor,
                is_cctv=True,
                device_hint=f"{rec.model} (SN: {rec.serial}, FW: {rec.firmware})",
                source="vendor_discovery",
            )
        )
    for d in dahua_devices:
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
    if hosts:
        session.update_hosts(hosts, cctv_only=True)


def _export_inventory(
    session: SessionState,
    iface_label: str,
    sadp_devices: list[SadpDeviceRecord],
    dahua_devices: list[dict[str, Any]],
    auto_prompt: bool = True,
) -> None:
    """Siapkan baris export 12-kolom standar SADP dan jalankan `export_report`."""
    headers = [
        "Protokol_Kanal",
        "IP",
        "Mask",
        "Gateway",
        "DHCP",
        "SDK_Port",
        "HTTP_Port",
        "MAC",
        "Model",
        "Serial_Number",
        "Firmware",
        "Status_Aktivasi",
    ]
    rows: list[list[str]] = [
        [
            r.protocol_channel,
            r.ip,
            r.ipv4_mask,
            r.ipv4_gateway,
            r.dhcp,
            r.command_port,
            r.http_port,
            r.mac or "-",
            r.model,
            r.serial,
            r.firmware,
            r.status,
        ]
        for r in sadp_devices
    ]
    for d in dahua_devices:
        rows.append(
            [
                "Dahua-37810",
                d["ip"],
                "-",
                "-",
                "-",
                "37777",
                "-",
                d["mac"] or "-",
                d["model"],
                d["serial"],
                d["firmware"],
                d["status"],
            ]
        )

    if auto_prompt:
        export_report(
            module_name="vendor_discovery",
            target=iface_label,
            headers=headers,
            rows=rows,
            summary_lines=[
                f"Interface: {iface_label}",
                f"Total SADP: {len(sadp_devices)}, Dahua: {len(dahua_devices)}",
            ],
            title="Discovery Vendor (SADP Pro & Dahua)",
            session=session,
        )


def _pick_sadp_device(sadp_devices: list[SadpDeviceRecord], action_label: str) -> Optional[SadpDeviceRecord]:
    if not sadp_devices:
        show_warning("Belum ada perangkat SADP terdeteksi. Jalankan Scan Multi-Kanal atau Probe terlebih dahulu.")
        return None
    if len(sadp_devices) == 1:
        return sadp_devices[0]
    console.print()
    for idx, rec in enumerate(sadp_devices, start=1):
        console.print(
            f"  [cyan][{idx}][/cyan] {rec.ip:<15} | {rec.mac or '-':<17} | {rec.model} | [{rec.status}]"
        )
    choice = prompt_int(f"Pilih nomor kamera untuk {action_label}", 1, len(sadp_devices), default=1)
    return sadp_devices[choice - 1]


def run_sadp_pro_suite(
    session: SessionState,
    iface_name: Optional[str] = None,
    listen_sec: Optional[int] = None,
    dahua_parser: Optional[Callable[[bytes, str], Optional[dict[str, Any]]]] = None,
    dahua_probe: Optional[bytes] = None,
    dahua_port: int = 37810,
) -> None:
    """Alur lengkap Modul 17 SADP Pro + Dahua DHDiscover (CLI one-shot & konsol interaktif)."""
    show_module_header(
        "Modul 17: Hikvision SADP Pro & Dahua Discovery Suite",
        "Scan multi-kanal (37020, 47020, FF02::C, L2 0x8033), Cross-Subnet Probe, Inspeksi 28-Field, Aktivasi & Config IP.",
    )
    iface = choose_interface(session, allow_down=False, prefer_wired=True, explicit_name=iface_name)
    if iface is None:
        return

    if listen_sec is None:
        listen_sec = 4 if session.non_interactive else prompt_int("Durasi dengar multi-kanal (detik)", 2, 15, default=4)

    with console.status("[bold cyan]Mengirim SADP Multi-Kanal (UDP 37020/47020, IPv6, L2 0x8033) + Dahua...[/bold cyan]"):
        sadp_devices, dahua_devices, ch_status = discover_sadp_multichannel(
            iface=iface,
            listen_sec=listen_sec,
            dahua_parser=dahua_parser,
            dahua_probe=dahua_probe,
            dahua_port=dahua_port,
        )

    status_summary = " | ".join(f"{k}: {v}" for k, v in ch_status.items())
    console.print(Panel(f"[dim]{status_summary}[/dim]", title="Status Kanal Discovery", border_style="blue"))

    _sync_session_cache(session, sadp_devices, dahua_devices)
    if sadp_devices or dahua_devices:
        _render_summary_table(sadp_devices, dahua_devices)
    else:
        show_warning(
            "Belum ada kamera merespons pada discovery multicast/L2 awal.\n"
            "Jika kamera berada di VLAN/subnet berbeda tanpa multicast, gunakan opsi Cross-Subnet Probe di bawah."
        )

    # Mode non-interaktif (--vendor / CLI pipeline) langsung selesai dan auto-export sesuai konfigurasi sesi
    if session.non_interactive:
        if sadp_devices or dahua_devices:
            _export_inventory(session, iface.name, sadp_devices, dahua_devices, auto_prompt=True)
        return

    # Menu Konsol Interaktif SADP Pro
    while True:
        console.print()
        console.print(
            Panel(
                "[cyan][1][/cyan] Scan ulang Multi-Kanal (37020 + 47020 + IPv6 + L2 0x8033 + Dahua)\n"
                "[cyan][2][/cyan] Cross-Subnet Active Probe (CProbe IP/CIDR via port 80/443/8000/8443)\n"
                "[cyan][3][/cyan] Detail Lengkap 28 Field Perangkat (ala ColumnConfig SADP)\n"
                "[cyan][4][/cyan] Aktivasi Kamera Hikvision Baru (Belum Aktivasi)\n"
                "[cyan][5][/cyan] Ubah Parameter Jaringan (IPv4 / Mask / Gateway / DHCP / Port)\n"
                "[cyan][6][/cyan] Export Inventaris ke CSV / TXT\n"
                "[cyan][0][/cyan] Kembali ke Menu Utama",
                title=f"SADP Pro Console — {len(sadp_devices)} Hikvision | {len(dahua_devices)} Dahua",
                border_style="cyan",
            )
        )
        action = prompt_int("Pilih aksi SADP", 0, 6, default=0)
        if action == 0:
            break

        if action == 1:
            sec = prompt_int("Durasi dengar multi-kanal (detik)", 2, 15, default=4)
            with console.status("[bold cyan]Memindai ulang semua kanal SADP + Dahua...[/bold cyan]"):
                sadp_devices, dahua_devices, _ = discover_sadp_multichannel(
                    iface=iface,
                    listen_sec=sec,
                    dahua_parser=dahua_parser,
                    dahua_probe=dahua_probe,
                    dahua_port=dahua_port,
                )
            _sync_session_cache(session, sadp_devices, dahua_devices)
            if sadp_devices or dahua_devices:
                _render_summary_table(sadp_devices, dahua_devices)
            else:
                show_warning("Tidak ada perangkat baru merespons.")

        elif action == 2:
            default_cidr = iface.network_cidr or "192.168.1.0/24"
            raw_target = prompt_text("Masukkan IP / daftar IP / subnet CIDR untuk probe lintas-subnet", default=default_cidr)
            try:
                target_ips = expand_ip_tokens(raw_target)
            except ValueError as exc:
                show_error(f"Format target IP/CIDR tidak valid: {exc}")
                continue
            if len(target_ips) > 1024:
                show_warning("Maksimal 1024 IP per siklus probe agar cepat dan aman; membatasi ke 1024 host pertama.")
                target_ips = target_ips[:1024]
            with console.status(f"[bold cyan]Menjalankan active HTTP/ISAPI probe ke {len(target_ips)} host...[/bold cyan]"):
                probed = probe_cross_subnet_hosts(target_ips)
            if not probed:
                show_warning("Tidak ditemukan endpoint Hikvision HTTP/ISAPI/8000 pada rentang tersebut.")
                continue
            merged_map = {(r.mac or r.ip): r for r in sadp_devices}
            for rec in probed:
                key = rec.mac or rec.ip
                merged_map[key] = merge_sadp_records(merged_map[key], rec) if key in merged_map else rec
            sadp_devices = sorted(merged_map.values(), key=lambda r: ip_sort_key(r.ip))
            _sync_session_cache(session, sadp_devices, dahua_devices)
            _render_summary_table(sadp_devices, dahua_devices)

        elif action == 3:
            target = _pick_sadp_device(sadp_devices, "inspeksi detail")
            if target:
                _render_device_detail_28(target)

        elif action == 4:
            inactive = [r for r in sadp_devices if r.is_activated is False]
            pool = inactive if inactive else sadp_devices
            target = _pick_sadp_device(pool, "aktivasi kamera")
            if not target:
                continue
            if target.is_activated is True:
                show_warning(f"Kamera {target.ip} ({target.mac}) sudah aktif.")
                continue
            console.print(
                f"[dim]Target: {target.ip} | MAC: {target.mac or '-'} | SN: {target.serial}[/dim]\n"
                "[dim]Kebijakan password Hikvision: 8-16 karakter, min. 2 kelas (huruf besar/kecil/angka/simbol).[/dim]"
            )
            pw1 = getpass.getpass("Masukkan password admin baru: ")
            pw2 = getpass.getpass("Konfirmasi password admin baru: ")
            if pw1 != pw2:
                show_error("Konfirmasi password tidak cocok.")
                continue
            with console.status(f"[bold cyan]Mengaktivasi perangkat {target.mac or target.ip}...[/bold cyan]"):
                ok, msg = activate_hikvision_device(iface, target, pw1)
            if ok:
                show_success(msg, title="Aktivasi Kamera Berhasil")
                target.activated = "true"
                target.status = "Aktif"
            else:
                show_error(msg, title="Aktivasi Gagal")

        elif action == 5:
            target = _pick_sadp_device(sadp_devices, "ubah parameter IP/Jaringan")
            if not target:
                continue
            use_dhcp = prompt_confirm("Aktifkan DHCP pada kamera ini?", default=(target.dhcp.lower() == "true"))
            def_ip = target.ip
            def_mask = target.ipv4_mask if target.ipv4_mask != "-" else "255.255.255.0"
            def_gw = target.ipv4_gateway if target.ipv4_gateway != "-" else (iface.gateway or "192.168.1.1")
            def_cmd = int(target.command_port) if target.command_port.isdigit() else 8000
            def_http = int(target.http_port) if target.http_port.isdigit() else 80

            new_ip = prompt_text("IPv4 Address baru", default=def_ip)
            new_mask = prompt_text("Subnet Mask baru", default=def_mask)
            new_gw = prompt_text("Gateway IPv4 baru", default=def_gw)
            cmd_port = prompt_int("CommandPort (SDK)", 1, 65535, default=def_cmd)
            http_port = prompt_int("HttpPort", 1, 65535, default=def_http)

            try:
                ipaddress.IPv4Address(new_ip)
                ipaddress.IPv4Address(new_mask)
                ipaddress.IPv4Address(new_gw)
            except ipaddress.AddressValueError as exc:
                show_error(f"Alamat IPv4 tidak valid: {exc}")
                continue

            cur_user = prompt_text("Username perangkat", default="admin")
            cur_pw = getpass.getpass(f"Password saat ini ({cur_user}@{target.ip}): ")
            with console.status(f"[bold cyan]Mengirim konfigurasi jaringan ke {target.mac or target.ip}...[/bold cyan]"):
                ok, msg = modify_hikvision_netparam(
                    iface=iface,
                    device=target,
                    current_password=cur_pw,
                    new_ip=new_ip,
                    new_mask=new_mask,
                    new_gateway=new_gw,
                    command_port=cmd_port,
                    http_port=http_port,
                    dhcp=use_dhcp,
                    username=cur_user,
                )
            if ok:
                show_success(msg, title="Konfigurasi IP Berhasil")
                target.ip = new_ip
                target.ipv4_mask = new_mask
                target.ipv4_gateway = new_gw
                target.command_port = str(cmd_port)
                target.http_port = str(http_port)
                target.dhcp = "true" if use_dhcp else "false"
                _sync_session_cache(session, sadp_devices, dahua_devices)
            else:
                show_error(msg, title="Ubah Parameter Gagal")

        elif action == 6:
            if not sadp_devices and not dahua_devices:
                show_warning("Belum ada data perangkat untuk diekspor.")
                continue
            _export_inventory(session, iface.name, sadp_devices, dahua_devices, auto_prompt=True)
