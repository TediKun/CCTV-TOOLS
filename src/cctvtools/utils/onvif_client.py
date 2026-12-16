"""Client SOAP ONVIF terpadu dengan dukungan WS-Security PasswordDigest & HTTP Digest."""

from __future__ import annotations

import base64
import hashlib
import os
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from xml.sax.saxutils import escape as xml_escape


@dataclass
class OnvifProfile:
    """Representasi profil media ONVIF hasil GetProfiles."""

    token: str
    name: str = ""
    resolution: str = ""


def build_wsse_header(username: str, password: str) -> str:
    """Bangun header SOAP WS-Security UsernameToken dengan PasswordDigest."""
    nonce_bytes = os.urandom(16)
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_digest = hashlib.sha1(
        nonce_bytes + created.encode("utf-8") + password.encode("utf-8")
    ).digest()
    digest_b64 = base64.b64encode(raw_digest).decode("ascii")

    return (
        '<s:Header>'
        '<wsse:Security s:mustUnderstand="1" '
        'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
        'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        "<wsse:UsernameToken>"
        f"<wsse:Username>{xml_escape(username)}</wsse:Username>"
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f"{digest_b64}</wsse:Password>"
        '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f"{nonce_b64}</wsse:Nonce>"
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken>"
        "</wsse:Security>"
        "</s:Header>"
    )


def build_soap_envelope(
    body_xml: str,
    extra_namespaces: str = "",
    username: str = "",
    password: str = "",
) -> str:
    """Bungkus body SOAP 1.2 dengan header WS-Security opsional."""
    header = build_wsse_header(username, password) if username else ""
    ns_str = f" {extra_namespaces.strip()}" if extra_namespaces.strip() else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"{ns_str}>'
        f"{header}"
        f"<s:Body>{body_xml}</s:Body>"
        "</s:Envelope>"
    )


def post_onvif_soap(
    url: str,
    payload: str,
    timeout: float = 3.5,
    username: str = "",
    password: str = "",
) -> tuple[Optional[int], str]:
    """Kirim request SOAP POST ke endpoint ONVIF (mendukung HTTP Digest/Basic bila ada kredensial)."""
    headers = {
        "Content-Type": "application/soap+xml; charset=utf-8",
        "User-Agent": "cctvtools/1.0",
    }
    req = urllib.request.Request(
        url,
        data=payload.encode("utf-8"),
        headers=headers,
        method="POST",
    )

    if username:
        pwd_mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pwd_mgr.add_password(None, url, username, password)
        opener = urllib.request.build_opener(
            urllib.request.HTTPDigestAuthHandler(pwd_mgr),
            urllib.request.HTTPBasicAuthHandler(pwd_mgr),
        )
        open_fn = opener.open
    else:
        open_fn = urllib.request.urlopen

    try:
        with open_fn(req, timeout=timeout) as resp:
            return resp.status, resp.read(131072).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(16384).decode("utf-8", errors="ignore")
            return exc.code, body
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, str(exc)


def soap_is_unauthorized(body: str) -> bool:
    """Deteksi apakah body SOAP Fault menandakan penolakan autentikasi."""
    low = body.lower()
    return any(
        token in low
        for token in ("notauthorized", "unauthorized", "authentication", "securityerror", "401")
    )


def derive_media_service_url(device_url: str) -> str:
    """Turunkan URL ONVIF media_service secara aman dari URL device_service."""
    parsed = urllib.parse.urlparse(device_url)
    if "device_service" in parsed.path.lower():
        new_path = parsed.path.replace("device_service", "media_service").replace(
            "Device_Service", "media_service"
        )
        if new_path != parsed.path:
            return urllib.parse.urlunparse(parsed._replace(path=new_path))
    return urllib.parse.urlunparse(parsed._replace(path="/onvif/media_service"))


def discover_onvif_device_url(
    ip: str,
    known_xaddrs: str = "",
    username: str = "",
    password: str = "",
) -> tuple[Optional[str], Optional[int], str]:
    """Temukan endpoint device_service ONVIF yang merespons untuk satu IP kamera."""
    body_xml = "<tds:GetDeviceInformation/>"
    ns = 'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"'

    candidate_urls: list[str] = []
    if known_xaddrs and known_xaddrs != "-":
        for item in known_xaddrs.split():
            if item.startswith(("http://", "https://")):
                candidate_urls.append(item)
    for port in (80, 8000, 8080, 8899):
        candidate_urls.append(f"http://{ip}:{port}/onvif/device_service")

    for url in dict.fromkeys(candidate_urls):
        env = build_soap_envelope(body_xml, ns, username=username, password=password)
        code, resp_body = post_onvif_soap(
            url, env, timeout=2.5, username=username, password=password
        )
        if code is not None:
            return url, code, resp_body
    return None, None, ""


def parse_onvif_profiles(xml_text: str) -> list[OnvifProfile]:
    """Parse daftar profil (token, nama, resolusi) dari respons GetProfiles."""
    profiles: list[OnvifProfile] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return profiles

    for elem in root.iter():
        if elem.tag.split("}", 1)[-1] != "Profiles":
            continue
        tok = elem.get("token")
        if not tok:
            continue
        name = ""
        width = ""
        height = ""
        for sub in elem.iter():
            stag = sub.tag.split("}", 1)[-1]
            text = (sub.text or "").strip()
            if stag == "Name" and text and not name:
                name = text
            elif stag == "Width" and text and not width:
                width = text
            elif stag == "Height" and text and not height:
                height = text
        res = f"{width}x{height}" if width and height else ""
        profiles.append(OnvifProfile(token=tok, name=name, resolution=res))
    return profiles


def parse_onvif_profile_tokens(xml_text: str) -> list[str]:
    """Ambil daftar token string dari respons GetProfiles."""
    return [p.token for p in parse_onvif_profiles(xml_text)]


def extract_xml_text_by_tag(xml_text: str, tag_name: str) -> str:
    """Ambil isi teks elemen pertama berdasarkan nama tag tanpa namespace."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ""
    for elem in root.iter():
        if elem.tag.split("}", 1)[-1] == tag_name and elem.text:
            return elem.text.strip()
    return ""
