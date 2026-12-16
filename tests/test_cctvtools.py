"""Unit tests untuk cctvtools."""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import types
import unittest
import urllib.error
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _install_rich_stub_if_missing() -> None:
    """Pasang stub ringan untuk rich hanya jika rich belum terpasang di lingkungan uji."""
    try:
        import rich  # noqa: F401
        return
    except ImportError:
        pass

    rich_mod = types.ModuleType("rich")
    box_mod = types.ModuleType("rich.box")
    box_mod.ROUNDED = "ROUNDED"
    box_mod.SIMPLE = "SIMPLE"

    class _DummyPanel:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

    class _DummyTable:
        def __init__(self, *args, **kwargs):
            self.rows = []

        def add_column(self, *args, **kwargs):
            pass

        def add_row(self, *args, **kwargs):
            self.rows.append(args)

    class _DummyConsole:
        def print(self, *args, **kwargs):
            pass

        def input(self, *args, **kwargs):
            return ""

        @contextmanager
        def status(self, *args, **kwargs):
            yield

    class _DummyPrompt:
        @staticmethod
        def ask(*args, **kwargs):
            return kwargs.get("default", "")

    class _DummyConfirm:
        @staticmethod
        def ask(*args, **kwargs):
            return kwargs.get("default", False)

    class _DummyLive:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def update(self, *args, **kwargs):
            pass

    class _DummyProgress:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def add_task(self, *args, **kwargs):
            return 1

        def update(self, *args, **kwargs):
            pass

    console_mod = types.ModuleType("rich.console")
    console_mod.Console = _DummyConsole
    panel_mod = types.ModuleType("rich.panel")
    panel_mod.Panel = _DummyPanel
    table_mod = types.ModuleType("rich.table")
    table_mod.Table = _DummyTable
    prompt_mod = types.ModuleType("rich.prompt")
    prompt_mod.Prompt = _DummyPrompt
    prompt_mod.Confirm = _DummyConfirm
    live_mod = types.ModuleType("rich.live")
    live_mod.Live = _DummyLive
    progress_mod = types.ModuleType("rich.progress")
    progress_mod.Progress = _DummyProgress
    progress_mod.SpinnerColumn = lambda *a, **k: None
    progress_mod.TextColumn = lambda *a, **k: None
    progress_mod.TimeElapsedColumn = lambda *a, **k: None

    rich_mod.box = box_mod
    sys.modules["rich"] = rich_mod
    sys.modules["rich.box"] = box_mod
    sys.modules["rich.console"] = console_mod
    sys.modules["rich.panel"] = panel_mod
    sys.modules["rich.table"] = table_mod
    sys.modules["rich.prompt"] = prompt_mod
    sys.modules["rich.live"] = live_mod
    sys.modules["rich.progress"] = progress_mod


_install_rich_stub_if_missing()

from cctvtools import main as cli_main  # noqa: E402
from cctvtools.modules import (  # noqa: E402
    ai_advisor,
    cctv_troubleshoot,
    ip_scanner,
    net_troubleshoot,
    planning_tools,
    security_audit,
    segment_sniffer,
)
from cctvtools.utils import exporter, gemini_client, network, nmap_parser, session, ui  # noqa: E402


class NetworkUtilsTests(unittest.TestCase):
    def test_group_free_ips_ranges(self) -> None:
        used = {"192.168.1.1", "192.168.1.2", "192.168.1.5", "192.168.1.6"}
        total, free_cnt, ranges = network.group_free_ips("192.168.1.0/29", used)
        # /29 usable: .1 .. .6 (6 host), terpakai 4 -> kosong .3 - .4 (2 host)
        self.assertEqual(total, 6)
        self.assertEqual(free_cnt, 2)
        self.assertEqual(ranges, ["192.168.1.3 - 192.168.1.4"])

    def test_group_free_ips_large_subnet_safeguard(self) -> None:
        total, free_cnt, ranges = network.group_free_ips("10.0.0.0/16", {"10.0.0.1"})
        self.assertEqual(total, 65534)
        self.assertEqual(free_cnt, 65533)
        self.assertIn("Subnet terlalu besar", ranges[0])

    def test_oui_and_cctv_classification(self) -> None:
        self.assertEqual(network.lookup_oui_vendor("28:57:be:11:22:33"), "Hikvision")
        self.assertEqual(network.lookup_oui_vendor("3c-ef-8c-aa-bb-cc"), "Dahua Technology")

        is_cam, _ = network.classify_cctv_device(vendor="", device_hint="IPC Web Service", ports=[])
        self.assertTrue(is_cam)

        is_pc, _ = network.classify_cctv_device(
            vendor="Intel Corporate",
            device_hint="Workstation",
            ports=[session.PortRecord(port=22, state="open", service="ssh")],
        )
        self.assertFalse(is_pc)

    def test_pacman_format_deduplicates(self) -> None:
        cmd = network.format_pacman_install_cmd(["iputils", "nmap", "iputils"])
        self.assertEqual(cmd, "sudo pacman -S iputils nmap")


class NmapParserTests(unittest.TestCase):
    def test_parse_nmap_hosts_with_cctv_and_pc(self) -> None:
        xml_sample = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="192.168.1.64" addrtype="ipv4"/>
            <address addr="28:57:BE:01:02:03" addrtype="mac"/>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http" product="Hikvision IP camera httpd"/>
                <script id="http-title" output="Login"/>
              </port>
              <port protocol="tcp" portid="554">
                <state state="open"/>
                <service name="rtsp" product="Hikvision rtspd"/>
              </port>
            </ports>
          </host>
          <host>
            <status state="up"/>
            <address addr="192.168.1.10" addrtype="ipv4"/>
            <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Dell"/>
            <ports>
              <port protocol="tcp" portid="22">
                <state state="open"/>
                <service name="ssh" product="OpenSSH" version="9.0"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        root = ET.fromstring(xml_sample)
        hosts = nmap_parser.parse_nmap_hosts(root)
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0].ip, "192.168.1.10")
        self.assertFalse(hosts[0].is_cctv)
        self.assertEqual(hosts[1].ip, "192.168.1.64")
        self.assertTrue(hosts[1].is_cctv)
        self.assertEqual(hosts[1].vendor, "Hikvision")

    def test_parse_dhcp_discover(self) -> None:
        xml_sample = """<?xml version="1.0"?>
        <nmaprun>
          <prescript>
            <script id="broadcast-dhcp-discover">
              <table key="Response 1 of 1">
                <elem key="IP Offered">192.168.1.105</elem>
                <elem key="Server Identifier">192.168.1.1</elem>
                <elem key="Subnet Mask">255.255.255.0</elem>
                <elem key="Router">192.168.1.1</elem>
                <elem key="IP Address Lease Time">1d00h00m00s</elem>
              </table>
            </script>
          </prescript>
        </nmaprun>
        """
        offers = nmap_parser.parse_dhcp_discover(ET.fromstring(xml_sample))
        self.assertEqual(len(offers), 1)
        self.assertEqual(offers[0]["IP Offered"], "192.168.1.105")
        self.assertEqual(offers[0]["Server Identifier"], "192.168.1.1")

    def test_parse_ssl_enum_ciphers_flags_deprecated(self) -> None:
        xml_sample = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="192.168.1.70" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="443">
                <state state="open"/>
                <script id="ssl-enum-ciphers">
                  <table key="TLSv1.0"><table key="ciphers"/></table>
                  <table key="TLSv1.2"><table key="ciphers"/></table>
                  <elem key="least strength">C</elem>
                </script>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        findings = nmap_parser.parse_ssl_enum_ciphers(ET.fromstring(xml_sample))
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["is_risky"])
        self.assertIn("TLSv1.0", findings[0]["deprecated"])

    def test_parse_upnp_info(self) -> None:
        xml_sample = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="192.168.1.25" addrtype="ipv4"/>
            <ports>
              <port protocol="udp" portid="1900">
                <state state="open"/>
                <script id="upnp-info" output="Server: Linux/3.10 UPnP/1.0&#10;Location: http://192.168.1.25:49152/desc.xml"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        items = nmap_parser.parse_upnp_info(ET.fromstring(xml_sample))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["ip"], "192.168.1.25")
        self.assertIn("49152", items[0]["location"])


class ProtocolAndModuleTests(unittest.TestCase):
    def test_parse_ws_discovery_response(self) -> None:
        soap = b"""<?xml version="1.0" encoding="UTF-8"?>
        <SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"
          xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
          <SOAP-ENV:Body>
            <d:ProbeMatches>
              <d:ProbeMatch>
                <d:Types>dn:NetworkVideoTransformer</d:Types>
                <d:Scopes>onvif://www.onvif.org/name/DS-2CD2143G0-I onvif://www.onvif.org/hardware/Hikvision onvif://www.onvif.org/MAC/28:57:be:11:22:33</d:Scopes>
                <d:XAddrs>http://192.168.1.64:80/onvif/device_service</d:XAddrs>
              </d:ProbeMatch>
            </d:ProbeMatches>
          </SOAP-ENV:Body>
        </SOAP-ENV:Envelope>
        """
        parsed = cctv_troubleshoot.parse_ws_discovery_response(soap, "192.168.1.64")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["mac"], "28:57:BE:11:22:33")
        self.assertIn("DS-2CD2143G0-I", parsed["model"])
        self.assertIn("device_service", parsed["xaddrs"])

    def test_parse_rtsp_response_and_thorough_fallback(self) -> None:
        raw = "RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nServer: Hikvision-Webs\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n"
        parsed = cctv_troubleshoot.parse_rtsp_response("192.168.1.64", 554, "/Streaming/Channels/101", "DESCRIBE", raw)
        self.assertEqual(parsed.status_code, 401)
        self.assertEqual(parsed.server, "Hikvision-Webs")
        self.assertIn("DESCRIBE", parsed.public_methods)

        # Pastikan fallback ke path vendor saat '/' mengembalikan 404
        with mock.patch.object(
            cctv_troubleshoot,
            "probe_rtsp_endpoint",
            side_effect=[
                cctv_troubleshoot.RtspProbeResult("192.168.1.64", 554, "/", "DESCRIBE", 404, "404 Not Found"),
                cctv_troubleshoot.RtspProbeResult("192.168.1.64", 554, "/Streaming/Channels/101", "DESCRIBE", 200, "200 OK"),
            ],
        ):
            res = cctv_troubleshoot.probe_rtsp_thorough("192.168.1.64", 554, method="DESCRIBE")
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.path, "/Streaming/Channels/101")

    def test_watchdog_stat_metrics(self) -> None:
        st = net_troubleshoot.WatchdogStat(ip="192.168.1.64")
        st.record(True, 2.0)
        st.record(True, 4.0)
        st.record(False, None)
        st.record(False, None)
        st.record(True, 6.0)
        self.assertEqual(st.sent, 5)
        self.assertEqual(st.received, 3)
        self.assertEqual(st.disconnects, 1)
        self.assertEqual(st.loss_pct, 40.0)
        self.assertEqual(st.min_rtt, 2.0)
        self.assertEqual(st.avg_rtt, 4.0)
        self.assertEqual(st.max_rtt, 6.0)

    def test_parse_ethtool_output(self) -> None:
        sample = """Settings for enp3s0:
        Speed: 100Mb/s
        Duplex: Half
        Auto-negotiation: on
        Link detected: yes
        """
        parsed = net_troubleshoot.parse_ethtool_output(sample)
        self.assertEqual(parsed["speed"], "100Mb/s")
        self.assertEqual(parsed["duplex"], "Half")
        self.assertEqual(parsed["link_detected"], "yes")

    def test_probe_onvif_auth_detects_exposed_stream_uri(self) -> None:
        dev_ok = (200, "<GetDeviceInformationResponse><Manufacturer>Cam</Manufacturer></GetDeviceInformationResponse>")
        prof_ok = (200, '<GetProfilesResponse><Profiles token="Profile_1"/></GetProfilesResponse>')
        uri_ok = (200, "<GetStreamUriResponse><MediaUri><Uri>rtsp://192.168.1.64:554/live/ch00_0</Uri></MediaUri></GetStreamUriResponse>")

        with mock.patch.object(
            security_audit,
            "_post_soap",
            side_effect=[dev_ok, prof_ok, uri_ok],
        ):
            verdict, endpoint, detail, rtsp_paths = security_audit.probe_onvif_auth(
                "192.168.1.64", known_xaddrs="http://192.168.1.64:80/onvif/device_service"
            )
            self.assertEqual(verdict, "BERISIKO")
            self.assertIn("media_service", endpoint)
            self.assertIn("/live/ch00_0", rtsp_paths)
            self.assertIn("GetStreamUri", detail)


class SessionAndExporterTests(unittest.TestCase):
    def test_session_cache_and_ip_tokens(self) -> None:
        st = session.SessionState()
        st.update_hosts(
            [
                session.HostRecord(ip="192.168.1.64", is_cctv=True, vendor="Hikvision"),
                session.HostRecord(ip="192.168.1.10", is_cctv=False, vendor="Intel"),
            ],
            subnet="192.168.1.0/24",
        )
        self.assertEqual(len(st.last_alive_hosts), 2)
        self.assertEqual(len(st.last_cctv_hosts), 1)
        self.assertEqual(ui.expand_ip_tokens("192.168.1.1, 10.0.0.0/30"), ["192.168.1.1", "10.0.0.1", "10.0.0.2"])

    def test_export_report_csv_and_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "cctvtools_reports"
            with (
                mock.patch.object(exporter, "resolve_user_reports_dir", return_value=(reports_dir, None)),
                mock.patch.object(exporter, "prompt_confirm", return_value=True),
                mock.patch.object(exporter, "prompt_int", return_value=1),
            ):
                csv_path = exporter.export_report(
                    "quick_scan",
                    "192.168.1.0/24",
                    ["Status", "IP"],
                    [["TERPAKAI", "192.168.1.64"]],
                )
            self.assertIsNotNone(csv_path)
            assert csv_path is not None
            self.assertTrue(csv_path.exists())
            self.assertIn("cctvtools_quick_scan_192.168.1.0_24_", csv_path.name)
            with csv_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows, [["Status", "IP"], ["TERPAKAI", "192.168.1.64"]])

            with (
                mock.patch.object(exporter, "resolve_user_reports_dir", return_value=(reports_dir, None)),
                mock.patch.object(exporter, "prompt_confirm", return_value=True),
                mock.patch.object(exporter, "prompt_int", return_value=2),
            ):
                txt_path = exporter.export_report(
                    "cek_ip",
                    "192.168.1.50",
                    ["IP", "Status"],
                    [["192.168.1.50", "AMAN / KOSONG"]],
                    summary_lines=["IP: 192.168.1.50"],
                )
            self.assertIsNotNone(txt_path)
            assert txt_path is not None
            txt_content = txt_path.read_text(encoding="utf-8")
            self.assertIn("AMAN / KOSONG", txt_content)

    def test_menu_dispatch_complete(self) -> None:
        self.assertEqual(set(cli_main.MENU_DISPATCH.keys()), set(range(1, 23)))

    def test_lldp_tlv_parser_vlan_and_poe(self) -> None:
        def tlv(t: int, val: bytes) -> bytes:
            hdr = ((t & 0x7F) << 9) | (len(val) & 0x1FF)
            return hdr.to_bytes(2, "big") + val

        payload = b"".join(
            [
                tlv(2, b"\x05Gi1/0/8"),
                tlv(5, b"SW-CCTV-LANTAI1"),
                tlv(8, b"\x05\x01\xc0\xa8\x01\xfe\x00"),
                tlv(127, b"\x00\x80\xc2\x01\x00\x64"),  # PVID VLAN 100
                tlv(127, b"\x00\x12\xbb\x04\x11\x01\x2c"),  # 0x012c = 300 -> 30.0W PoE+
                tlv(0, b""),
            ]
        )
        info = segment_sniffer.parse_lldp_tlvs(payload)
        self.assertEqual(info.system_name, "SW-CCTV-LANTAI1")
        self.assertEqual(info.port_id, "Gi1/0/8")
        self.assertEqual(info.mgmt_ip, "192.168.1.254")
        self.assertEqual(info.pvid_vlan, 100)
        self.assertEqual(info.poe_watts, 30.0)

    def test_sadp_and_dahua_parsers(self) -> None:
        sadp_xml = (
            b'<?xml version="1.0" encoding="utf-8"?><ProbeMatch>'
            b"<DeviceDescription>DS-2CD1023G0E-I</DeviceDescription>"
            b"<DeviceSN>DS-2CD102320240101AAWR123456</DeviceSN>"
            b"<MAC>28-57-be-12-34-56</MAC>"
            b"<IPv4Address>192.168.1.64</IPv4Address>"
            b"<SoftwareVersion>V5.7.10</SoftwareVersion>"
            b"<Activated>false</Activated></ProbeMatch>"
        )
        s = cctv_troubleshoot.parse_sadp_response(sadp_xml, "192.168.1.64")
        self.assertIsNotNone(s)
        assert s is not None
        self.assertEqual(s["mac"], "28:57:BE:12:34:56")
        self.assertEqual(s["status"], "Belum Aktivasi")

        dahua_pkt = b"\x20\x00\x00\x00DHIP" + b"\x00" * 24 + (
            b'{"params":{"deviceInfo":{"IPv4Address":{"IPAddress":"192.168.1.108"},'
            b'"Mac":"3c:ef:8c:11:22:33","DeviceType":"IPC-HFW2431S","SerialNo":"8G0123","Version":"2.840","Init":0}}}'
        )
        d = cctv_troubleshoot.parse_dahua_discovery_response(dahua_pkt, "192.168.1.108")
        self.assertIsNotNone(d)
        assert d is not None
        self.assertEqual(d["ip"], "192.168.1.108")
        self.assertEqual(d["mac"], "3C:EF:8C:11:22:33")
        self.assertEqual(d["status"], "Belum Aktivasi")

    def test_ffprobe_and_onvif_datetime_and_ethtool_stats(self) -> None:
        ff_json = (
            '{"streams":[{"codec_type":"video","codec_name":"hevc","width":2560,'
            '"height":1440,"avg_frame_rate":"25/1","bit_rate":"2560000"}],'
            '"format":{"bit_rate":"2600000"}}'
        )
        parsed = cctv_troubleshoot.parse_ffprobe_stream_json(ff_json)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["codec"], "H.265 (HEVC)")
        self.assertEqual(parsed["resolution"], "2560x1440")
        self.assertEqual(parsed["fps"], 25.0)
        self.assertEqual(parsed["bitrate_kbps"], 2560.0)

        onvif_dt = (
            "<GetSystemDateAndTimeResponse><SystemDateAndTime><UTCDateTime>"
            "<Time><Hour>12</Hour><Minute>30</Minute><Second>45</Second></Time>"
            "<Date><Year>2026</Year><Month>12</Month><Day>16</Day></Date>"
            "</UTCDateTime></SystemDateAndTime></GetSystemDateAndTimeResponse>"
        )
        dt = cctv_troubleshoot.parse_onvif_system_datetime(onvif_dt)
        self.assertIsNotNone(dt)
        assert dt is not None
        self.assertEqual((dt.year, dt.month, dt.day, dt.hour), (2026, 12, 16, 12))

        stats_raw = "NIC statistics:\n     rx_packets: 12000\n     rx_crc_errors: 14\n     rx_dropped: 0\n     tx_errors: 2\n"
        errs = net_troubleshoot.parse_ethtool_stats(stats_raw)
        self.assertEqual(errs, {"rx_crc_errors": 14, "tx_errors": 2})

    def test_single_ip_closed_tcp_and_media_url_derivation(self) -> None:
        xml_closed = ET.fromstring(
            '<nmaprun><host><status state="up" reason="reset"/><address addr="10.0.0.5" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>'
        )
        self.assertTrue(ip_scanner._has_closed_tcp_reply(xml_closed))
        self.assertEqual(
            security_audit._derive_media_service_url("http://192.168.1.64:8080/onvif/Device_Service"),
            "http://192.168.1.64:8080/onvif/media_service",
        )

    def test_storage_calculator_and_combined_handover_report(self) -> None:
        est = planning_tools.calculate_storage_and_bandwidth(
            cameras=8, bitrate_kbps=2000.0, hours_per_day=24, retention_days=10, overhead_pct=10.0
        )
        self.assertEqual(est.total_bandwidth_mbps, 16.0)
        self.assertGreater(est.total_tb_decimal, est.total_tib_binary)

        st = session.SessionState()
        st.record_section(
            module_name="deep_cctv_scan",
            title="Deep CCTV Scan",
            target="192.168.1.0/24",
            headers=["IP", "Vendor"],
            rows=[["192.168.1.64", "<Hikvision>"]],
            summary_lines=["Total CCTV: 1"],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            reports_dir = Path(tmpdir) / "cctvtools_reports"
            with mock.patch.object(
                exporter,
                "prepare_user_output_path",
                side_effect=lambda name: ((reports_dir.mkdir(parents=True, exist_ok=True), reports_dir / name)[1], None),
            ):
                paths = exporter.export_combined_handover_report(
                    session=st,
                    topology_lines=["Interface: enp3s0"],
                    fmt="both",
                    project_name="Gudang Utama",
                    ai_summary="Prioritas Tinggi: Nonaktifkan Telnet.",
                )
            self.assertEqual(len(paths), 2)
            md_txt = paths[0].read_text(encoding="utf-8")
            html_txt = paths[1].read_text(encoding="utf-8")
            self.assertIn("Gudang Utama", md_txt)
            self.assertIn("Prioritas Tinggi: Nonaktifkan Telnet.", md_txt)
            self.assertIn("Prioritas Tinggi: Nonaktifkan Telnet.", html_txt)
            self.assertIn("&lt;Hikvision&gt;", html_txt)

    def test_gemini_dotenv_collection_and_multi_key_failover(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_home = Path(tmpdir)
            env_dir = tmp_home / ".config" / "cctvtools"
            env_dir.mkdir(parents=True)
            (env_dir / ".env").write_text(
                'GEMINI_API_KEYS="AIzaKeyFromEnv1, AIzaKeyFromEnv2"\n',
                encoding="utf-8",
            )
            cfg = gemini_client.GeminiConfig(model="gemini-2.5-flash", keys=["AIzaKeyFromCfg1"])

            with (
                mock.patch.object(gemini_client, "resolve_real_user_home", return_value=(tmp_home, None)),
                mock.patch.object(gemini_client, "load_gemini_config", return_value=cfg),
                mock.patch.object(Path, "cwd", return_value=tmp_home),
                mock.patch.dict("os.environ", {"GEMINI_API_KEY": "", "GEMINI_API_KEYS": ""}, clear=False),
            ):
                keys = gemini_client.collect_gemini_keys()
                self.assertEqual(
                    [k for k, _ in keys],
                    ["AIzaKeyFromCfg1", "AIzaKeyFromEnv1", "AIzaKeyFromEnv2"],
                )
                self.assertEqual(gemini_client.mask_api_key("AIzaKeyFromCfg1"), "AIzaKe...Cfg1")

                # Simulasikan key #1 kena 429, lalu key #2 berhasil
                st = session.SessionState()
                err_429 = urllib.error.HTTPError(
                    url="https://example.invalid",
                    code=429,
                    msg="Too Many Requests",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=io.BytesIO(b"quota exceeded"),
                )
                with mock.patch.object(
                    gemini_client,
                    "_call_single_gemini_key",
                    side_effect=[err_429, "Analisis OK dari key kedua"],
                ) as mock_call:
                    text, used_masked, model = gemini_client.generate_gemini_text(
                        "Tes prompt", session=st
                    )
                self.assertEqual(text, "Analisis OK dari key kedua")
                self.assertIn("AIzaKe...Env1", used_masked)
                self.assertEqual(model, "gemini-2.5-flash")
                self.assertEqual(st.gemini_key_index, 1)
                self.assertEqual(mock_call.call_count, 2)

                # Simulasikan offline (URLError): harus berhenti tanpa mencoba semua key
                with mock.patch.object(
                    gemini_client,
                    "_call_single_gemini_key",
                    side_effect=urllib.error.URLError("Network is unreachable"),
                ) as mock_offline:
                    with self.assertRaises(gemini_client.GeminiError):
                        gemini_client.generate_gemini_text("Tes offline", session=st)
                    self.assertEqual(mock_offline.call_count, 1)

    def test_build_session_context_for_ai(self) -> None:
        st = session.SessionState()
        st.update_hosts([session.HostRecord(ip="192.168.1.64", is_cctv=True, vendor="Hikvision")])
        st.record_section(
            module_name="audit_port",
            title="Audit Port Tidak Aman",
            target="192.168.1.0/24",
            headers=["IP", "Port"],
            rows=[["192.168.1.64", "23/tcp"]],
            summary_lines=["Temuan: 1"],
        )
        with mock.patch.object(ai_advisor, "get_network_topology", return_value=network.TopologyInfo()):
            ctx = ai_advisor.build_session_context_for_ai(st)
        self.assertIn("192.168.1.64", ctx)
        self.assertIn("Audit Port Tidak Aman", ctx)
        self.assertIn("23/tcp", ctx)

    def test_segment_sniffer_helpers_and_restore(self) -> None:
        seg = segment_sniffer.DetectedSegment(cidr="10.20.30.0/24")
        seg.arp_targets["10.20.30.1"] += 5
        self.assertEqual(seg.predicted_gateway, "10.20.30.1")
        seg.dhcp_routers["10.20.30.254"] += 1
        self.assertEqual(seg.predicted_gateway, "10.20.30.254")

        self.assertTrue(segment_sniffer._is_usable_unicast_ipv4("10.20.30.5"))
        self.assertFalse(segment_sniffer._is_usable_unicast_ipv4("0.0.0.0"))
        self.assertFalse(segment_sniffer._is_usable_unicast_ipv4("169.254.1.1"))
        self.assertFalse(segment_sniffer._is_usable_unicast_ipv4("239.255.255.250"))

        st = session.SessionState()
        st.added_temp_ips.append(session.AddedIpRecord(interface="enp3s0", ip_cidr="10.20.30.254/24"))
        st.interface_snapshots["enp3s0"] = session.InterfaceSnapshot(
            interface="enp3s0", nm_managed=True, nm_connection="Wired connection 1"
        )
        with (
            mock.patch.object(segment_sniffer.shutil, "which", return_value="/usr/bin/nmcli"),
            mock.patch.object(segment_sniffer.subprocess, "run") as mock_run,
            mock.patch.object(segment_sniffer, "get_network_topology", return_value=network.TopologyInfo()),
        ):
            mock_run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            segment_sniffer._run_restore_flow(st)
        self.assertEqual(st.added_temp_ips, [])
        calls = [c.args[0] for c in mock_run.call_args_list]
        self.assertIn(["ip", "addr", "del", "10.20.30.254/24", "dev", "enp3s0"], calls)
        self.assertIn(["nmcli", "connection", "up", "Wired connection 1", "ifname", "enp3s0"], calls)

    def test_quick_scan_updates_session_cache(self) -> None:
        xml_sample = ET.fromstring(
            """<?xml version="1.0"?><nmaprun>
            <host><status state="up"/><address addr="192.168.50.10" addrtype="ipv4"/></host>
            </nmaprun>"""
        )
        st = session.SessionState()
        with (
            mock.patch.object(ip_scanner, "require_binaries", return_value=True),
            mock.patch.object(ip_scanner, "select_subnet_target", return_value=("192.168.50.0/29", True, "enp3s0")),
            mock.patch.object(ip_scanner, "run_nmap_xml", return_value=xml_sample),
            mock.patch.object(ip_scanner, "export_report", return_value=None),
        ):
            ip_scanner.run_quick_scan(st)
        self.assertEqual(st.last_scan_subnet, "192.168.50.0/29")
        self.assertEqual([h.ip for h in st.last_alive_hosts], ["192.168.50.10"])

    def test_main_loop_handles_ctrl_c_cleanly(self) -> None:
        with (
            mock.patch.object(cli_main, "show_startup_dependency_notice"),
            mock.patch.object(cli_main, "render_topology_header"),
            mock.patch.object(cli_main, "render_main_menu"),
            mock.patch.object(cli_main, "pause_enter"),
            mock.patch.object(cli_main, "prompt_text", side_effect=["2", "0"]),
            mock.patch.dict(cli_main.MENU_DISPATCH, {2: mock.Mock(side_effect=KeyboardInterrupt)}),
        ):
            # Tidak boleh melempar KeyboardInterrupt keluar loop
            cli_main.run_interactive_loop()


if __name__ == "__main__":
    unittest.main()
