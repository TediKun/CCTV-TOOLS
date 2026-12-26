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
    device_cut,
    ip_scanner,
    lab_gateway,
    lan_monitor,
    net_troubleshoot,
    planning_tools,
    sadp_pro,
    security_audit,
    segment_sniffer,
)
from cctvtools.utils import exporter, gemini_client, network, nmap_parser, onvif_client, session, ui  # noqa: E402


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
            "post_onvif_soap",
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
        self.assertEqual(set(cli_main.MENU_DISPATCH.keys()), set(range(1, 32)))

    def test_onvif_wsse_header_and_mass_config_helpers(self) -> None:
        hdr = onvif_client.build_wsse_header("admin", "Rahasia123")
        self.assertIn("PasswordDigest", hdr)
        self.assertIn("<wsse:Username>admin</wsse:Username>", hdr)

        prof_xml = (
            "<GetProfilesResponse>"
            '<Profiles token="MainStream"><Name>Main</Name>'
            "<VideoEncoderConfiguration><Resolution><Width>2560</Width><Height>1440</Height></Resolution></VideoEncoderConfiguration>"
            "</Profiles>"
            '<Profiles token="SubStream"><Name>Sub</Name></Profiles>'
            "</GetProfilesResponse>"
        )
        profs = onvif_client.parse_onvif_profiles(prof_xml)
        self.assertEqual(len(profs), 2)
        self.assertEqual((profs[0].token, profs[0].resolution), ("MainStream", "2560x1440"))

        with (
            mock.patch.object(
                cctv_troubleshoot,
                "discover_onvif_device_url",
                return_value=("http://192.168.1.64:80/onvif/device_service", 200, "<Model>DS-2CD</Model>"),
            ),
            mock.patch.object(
                cctv_troubleshoot,
                "post_onvif_soap",
                side_effect=[
                    (200, prof_xml),
                    (200, "<Uri>rtsp://192.168.1.64:554/Streaming/Channels/101</Uri>"),
                    (200, "<Uri>http://192.168.1.64/onvif-http/snapshot?Profile_1</Uri>"),
                    (200, "<Uri>rtsp://192.168.1.64:554/Streaming/Channels/102</Uri>"),
                    (200, "<SetSystemDateAndTimeResponse/>"),
                    (200, "<SystemRebootResponse><Message>Rebooting</Message></SystemRebootResponse>"),
                ],
            ),
        ):
            uri_res = cctv_troubleshoot.extract_onvif_uris_for_camera("192.168.1.64", username="admin", password="pw")
            self.assertTrue(uri_res["ok"])
            self.assertEqual(len(uri_res["streams"]), 2)
            self.assertIn("snapshot", str(uri_res["snapshot_uri"]))

            ok_sync, _ = cctv_troubleshoot.sync_onvif_time_for_camera("192.168.1.64", username="admin", password="pw")
            self.assertTrue(ok_sync)

            ok_reb, reb_msg = cctv_troubleshoot.reboot_onvif_camera("192.168.1.64", username="admin", password="pw")
            self.assertTrue(ok_reb)
            self.assertEqual(reb_msg, "Rebooting")

    def test_baseline_diff_and_ip_plan_builder(self) -> None:
        base = [
            {"ip": "192.168.1.10", "mac": "AA:AA:AA:AA:AA:01", "vendor": "Hikvision", "ports": [80, 554]},
            {"ip": "192.168.1.11", "mac": "AA:AA:AA:AA:AA:02", "vendor": "Hikvision", "ports": [80, 554]},
            {"ip": "192.168.1.12", "mac": "AA:AA:AA:AA:AA:03", "vendor": "Dahua", "ports": [80, 37777]},
        ]
        curr = [
            {"ip": "192.168.1.10", "mac": "AA:AA:AA:AA:AA:01", "vendor": "Hikvision", "ports": [80, 554]},
            {"ip": "192.168.1.12", "mac": "BB:BB:BB:BB:BB:99", "vendor": "Unknown", "ports": [80, 37777]},
            {"ip": "192.168.1.25", "mac": "CC:CC:CC:CC:CC:01", "vendor": "Intel", "ports": [22]},
        ]
        diff = planning_tools.compute_baseline_diff(base, curr, compare_ports=True)
        self.assertTrue(diff.has_changes)
        self.assertEqual([h["ip"] for h in diff.missing], ["192.168.1.11"])
        self.assertEqual([h["ip"] for h in diff.new], ["192.168.1.25"])
        self.assertEqual(len(diff.mac_changed), 1)
        self.assertEqual(diff.unchanged_count, 1)

        plan, warn = planning_tools.build_ip_allocation_plan(
            subnet_cidr="192.168.1.0/28",
            used_ips={"192.168.1.10", "192.168.1.12"},
            nvr_count=1,
            camera_count=1,
            start_ip="192.168.1.10",
            gateway_ip="192.168.1.1",
            avoid_ips={"192.168.1.11"},
        )
        self.assertIsNone(warn)
        self.assertEqual([(r["device"], r["ip"]) for r in plan], [
            ("NVR-01", "192.168.1.13"),
            ("CAM-01", "192.168.1.14"),
        ])

        plan_short, warn_short = planning_tools.build_ip_allocation_plan(
            subnet_cidr="192.168.1.0/28",
            used_ips={"192.168.1.10", "192.168.1.12"},
            nvr_count=1,
            camera_count=2,
            start_ip="192.168.1.10",
            avoid_ips={"192.168.1.11"},
        )
        self.assertIsNotNone(warn_short)
        self.assertEqual(len(plan_short), 2)

    def test_mtu_traceroute_iperf3_and_cli_flags(self) -> None:
        # Simulasikan path MTU = 1492 (PPPoE)
        with (
            mock.patch.object(
                net_troubleshoot,
                "_ping_payload_df",
                side_effect=lambda _t, size: size <= 1464,
            ),
            mock.patch.object(net_troubleshoot, "run_ping", return_value=(True, 2.0)),
        ):
            self.assertEqual(net_troubleshoot.discover_path_mtu("10.0.0.1"), 1492)

        tr_out = "traceroute to 10.10.20.5 (10.10.20.5), 15 hops max\n 1  192.168.1.1  1.12 ms  1.05 ms\n 2  * * *\n 3  10.10.20.5  4.50 ms\n"
        hops = net_troubleshoot.parse_traceroute_output(tr_out)
        self.assertEqual(len(hops), 3)
        self.assertEqual(hops[0]["ip"], "192.168.1.1")
        self.assertEqual(hops[1]["rtt"], "Timeout")

        iperf_json = '{"end":{"sum_sent":{"bits_per_second":942000000,"retransmits":0},"sum_received":{"bits_per_second":941000000}}}'
        ip_res = net_troubleshoot.parse_iperf3_json(iperf_json)
        self.assertTrue(ip_res["ok"])
        self.assertEqual(ip_res["sent_mbps"], 942.0)

        parser = cli_main.build_arg_parser()
        args = parser.parse_args(["--quick", "192.168.1.0/24", "--export", "csv"])
        with mock.patch.object(ip_scanner, "run_quick_scan") as mock_quick:
            rc = cli_main.run_cli_mode(args)
        self.assertEqual(rc, 0)
        called_session = mock_quick.call_args.args[0]
        self.assertTrue(called_session.non_interactive)
        self.assertEqual(called_session.auto_export_fmt, "csv")
        self.assertEqual(mock_quick.call_args.kwargs["target_cidr"], "192.168.1.0/24")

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
            onvif_client.derive_media_service_url("http://192.168.1.64:8080/onvif/Device_Service"),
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


class LanMonitorAndLabGatewayTests(unittest.TestCase):
    def test_system_oui_table_and_device_category(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            oui_file = Path(tmpdir) / "nmap-mac-prefixes"
            oui_file.write_text("# comment\nAABBCC Test Vendor Inc\n001122 Apple Test\n", encoding="utf-8")
            network.load_system_oui_prefixes.cache_clear()
            try:
                with mock.patch.object(network, "SYSTEM_OUI_CANDIDATE_PATHS", (oui_file,)):
                    self.assertEqual(network.lookup_oui_vendor("aa-bb-cc-11-22-33"), "Test Vendor Inc")
                    # Prioritas Hikvision dari KNOWN_OUI_PREFIXES harus tetap terjaga
                    self.assertEqual(network.lookup_oui_vendor("28:57:be:aa:bb:cc"), "Hikvision")
            finally:
                network.load_system_oui_prefixes.cache_clear()

        self.assertEqual(network.guess_device_category(vendor="Hikvision"), "CCTV / NVR")
        self.assertEqual(network.guess_device_category(vendor="MikroTik", hostname="gw"), "Router / Switch / AP")
        self.assertEqual(network.guess_device_category(vendor="", mdns_services=["_googlecast"]), "Smart TV / Media")
        self.assertEqual(network.guess_device_category(vendor="Apple", hostname="iPhone-Budi"), "Mobile / Apple")

    def test_netbios_and_mdns_wire_parsers(self) -> None:
        # Bangun query NBSTAT valid dan respon simulasi berisi NAMA-PC + WORKGROUP + MAC
        q = network.build_nbstat_query(tx_id=0x1234)
        self.assertIn(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", q)

        nb_entries = (
            b"KASIR-PC       " + bytes([0x00]) + b"\x04\x00"  # unique workstation
            + b"WORKGROUP      " + bytes([0x1E]) + b"\x84\x00"  # group name
        )
        mac_bytes = bytes.fromhex("AABBCCDDEEFF")
        rdata = bytes([2]) + nb_entries + mac_bytes
        resp_nb = (
            b"\x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
            + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
            + b"\x00\x21\x00\x01\x00\x00\x00\x10"
            + len(rdata).to_bytes(2, "big")
            + rdata
        )
        parsed_nb = network.parse_nbstat_response(resp_nb)
        self.assertIsNotNone(parsed_nb)
        assert parsed_nb is not None
        self.assertEqual(parsed_nb["hostname"], "KASIR-PC")
        self.assertEqual(parsed_nb["workgroup"], "WORKGROUP")
        self.assertEqual(parsed_nb["mac"], "AA:BB:CC:DD:EE:FF")

        # Bangun & parse mDNS response berisi PTR + A record
        mdns_q = network.build_mdns_query(["_airplay._tcp.local"], qtype=12)
        self.assertTrue(len(mdns_q) > 12)
        # Answer: macbook.local A 192.168.1.55
        host_wire = b"\x07macbook\x05local\x00"
        mdns_resp = (
            b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
            + host_wire
            + b"\x00\x01\x00\x01\x00\x00\x00\x78\x00\x04\xc0\xa8\x01\x37"
        )
        parsed_dns = network.parse_dns_response_packet(mdns_resp)
        self.assertEqual(parsed_dns["A"], [{"name": "macbook.local", "ip": "192.168.1.55"}])

    def test_live_lan_watcher_reconciliation(self) -> None:
        tracked: dict[str, lan_monitor.LANWatchEntry] = {}
        lan_monitor.reconcile_lan_snapshot(
            tracked,
            [session.HostRecord(ip="192.168.1.10", mac="AA:AA:AA:AA:AA:01", vendor="Hikvision")],
            timestamp_str="10:00:00",
        )
        self.assertEqual(tracked["192.168.1.10"].status, "ONLINE")

        # Siklus 2: host .10 hilang (OFFLINE), host .20 muncul (BARU)
        lan_monitor.reconcile_lan_snapshot(
            tracked,
            [session.HostRecord(ip="192.168.1.20", mac="BB:BB:BB:BB:BB:02", vendor="Apple")],
            timestamp_str="10:00:10",
        )
        self.assertEqual(tracked["192.168.1.10"].status, "OFFLINE")
        self.assertEqual(tracked["192.168.1.20"].status, "BARU")

        # Siklus 3: host .10 kembali tetapi dengan MAC berbeda -> MAC BERUBAH!
        lan_monitor.reconcile_lan_snapshot(
            tracked,
            [
                session.HostRecord(ip="192.168.1.10", mac="CC:CC:CC:CC:CC:03"),
                session.HostRecord(ip="192.168.1.20", mac="BB:BB:BB:BB:BB:02"),
            ],
            timestamp_str="10:00:20",
        )
        self.assertEqual(tracked["192.168.1.10"].status, "MAC BERUBAH!")
        self.assertEqual(tracked["192.168.1.10"].prev_mac, "AA:AA:AA:AA:AA:01")
        self.assertEqual(tracked["192.168.1.20"].status, "ONLINE")

    def test_arp_guard_detector_and_pin_commands(self) -> None:
        guard = lan_monitor.ArpGuardMonitor(
            gateway_ip="192.168.1.1",
            initial_bindings={"192.168.1.1": "11:22:33:44:55:66", "192.168.1.50": "AA:BB:CC:DD:EE:01"},
            burst_threshold=4,
            burst_window_sec=5.0,
        )
        # Normal packet
        self.assertIsNone(guard.process_arp_event(2, "192.168.1.1", "11:22:33:44:55:66", now=1.0))
        # Gateway spoof
        alert_gw = guard.process_arp_event(2, "192.168.1.1", "DE:AD:BE:EF:00:01", now=2.0)
        self.assertIsNotNone(alert_gw)
        assert alert_gw is not None
        self.assertEqual(alert_gw.kind, "GATEWAY_SPOOF")

        # IP-MAC flip pada host non-gateway
        alert_flip = guard.process_arp_event(2, "192.168.1.50", "AA:BB:CC:DD:EE:99", now=2.5)
        self.assertIsNotNone(alert_flip)
        assert alert_flip is not None
        self.assertEqual(alert_flip.kind, "ARP_FLIP")

        # Burst reply threshold (4 reply cepat dari MAC baru)
        for t in (10.0, 10.2, 10.4):
            guard.process_arp_event(2, "192.168.1.77", "99:88:77:66:55:44", now=t)
        alert_burst = guard.process_arp_event(2, "192.168.1.77", "99:88:77:66:55:44", now=10.6)
        self.assertIsNotNone(alert_burst)
        assert alert_burst is not None
        self.assertEqual(alert_burst.kind, "ARP_REPLY_BURST")

        # Command pin & restore
        self.assertEqual(
            lan_monitor.build_pin_arp_command("enp3s0", "192.168.1.1", "11-22-33-44-55-66"),
            ["ip", "neigh", "replace", "192.168.1.1", "lladdr", "11:22:33:44:55:66", "dev", "enp3s0", "nud", "permanent"],
        )
        self.assertEqual(
            lan_monitor.build_unpin_arp_command("enp3s0", "192.168.1.1", "11:22:33:44:55:66"),
            ["ip", "neigh", "replace", "192.168.1.1", "lladdr", "11:22:33:44:55:66", "dev", "enp3s0", "nud", "reachable"],
        )

    def test_lab_gateway_nft_and_tc_builders_and_cleanup(self) -> None:
        nft_cmds = lab_gateway.build_nft_isolation_cmds("192.168.10.55")
        self.assertIn(["nft", "add", "table", "inet", "cctvtools_lab"], nft_cmds)
        self.assertEqual(nft_cmds[-1][0:6], ["nft", "add", "rule", "inet", "cctvtools_lab", "forward"])

        tc_cmds = lab_gateway.build_tc_ratelimit_cmds("enp3s0", "192.168.10.55", rate_kbps=512, class_minor=10)
        self.assertEqual(
            tc_cmds[0],
            ["tc", "qdisc", "replace", "dev", "enp3s0", "root", "handle", "1:", "htb", "default", "0"],
        )
        self.assertIn("512kbit", tc_cmds[1])
        with self.assertRaises(ValueError):
            lab_gateway.build_tc_ratelimit_cmds("lo", "192.168.10.55", rate_kbps=512)

        st = session.SessionState(lab_nft_active=True, active_lab_tc_ifaces={"enp3s0"}, initial_ip_forward="0")
        with (
            mock.patch.object(lab_gateway.shutil, "which", return_value="/usr/bin/tool"),
            mock.patch.object(lab_gateway.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
            mock.patch.object(lab_gateway, "set_ip_forward_state", return_value=(True, "IPv4 forwarding diatur ke 0.")),
        ):
            ok, notes = lab_gateway.cleanup_lab_gateway(st)
        self.assertTrue(ok)
        self.assertFalse(st.lab_nft_active)
        self.assertEqual(st.active_lab_tc_ifaces, set())
        self.assertIsNone(st.initial_ip_forward)
        self.assertEqual(len(notes), 3)

    def test_new_cli_flags_lan_id_and_arp_guard(self) -> None:
        parser = cli_main.build_arg_parser()
        args_lan = parser.parse_args(["--lan-id", "192.168.2.0/24"])
        with mock.patch.object(lan_monitor, "run_lan_device_identifier") as mock_lan:
            self.assertEqual(cli_main.run_cli_mode(args_lan), 0)
        self.assertEqual(mock_lan.call_args.kwargs["target_cidr"], "192.168.2.0/24")

        args_guard = parser.parse_args(["--arp-guard", "wlan0"])
        with mock.patch.object(lan_monitor, "run_arp_guard") as mock_guard:
            self.assertEqual(cli_main.run_cli_mode(args_guard), 0)
        self.assertEqual(mock_guard.call_args.kwargs["iface_name"], "wlan0")

        args_watch = parser.parse_args(["--watch-lan", "192.168.3.0/24"])
        with mock.patch.object(lan_monitor, "run_live_lan_watcher") as mock_watch:
            self.assertEqual(cli_main.run_cli_mode(args_watch), 0)
        self.assertEqual(mock_watch.call_args.kwargs["target_cidr"], "192.168.3.0/24")


    def test_mdns_qu_bit_and_thread_safe_ptr_resolver(self) -> None:
        import socket
        import struct

        # Default build_mdns_query harus set QU=0x8001 (RFC 6762 unicast-response)
        pkt_qu = network.build_mdns_query(["_onvif._udp.local"], qtype=12)
        qclass_qu = struct.unpack_from("!H", pkt_qu, len(pkt_qu) - 2)[0]
        self.assertEqual(qclass_qu, 0x8001)

        # unicast_response=False harus menghasilkan QCLASS 0x0001
        pkt_qm = network.build_mdns_query(["_onvif._udp.local"], qtype=12, unicast_response=False)
        qclass_qm = struct.unpack_from("!H", pkt_qm, len(pkt_qm) - 2)[0]
        self.assertEqual(qclass_qm, 0x0001)

        prev_timeout = socket.getdefaulttimeout()
        with tempfile.TemporaryDirectory() as tmpdir:
            hosts_f = Path(tmpdir) / "hosts"
            hosts_f.write_text("192.168.10.22 nvr-utama.lan nvr-utama\n", encoding="utf-8")
            resolv_f = Path(tmpdir) / "resolv.conf"
            resolv_f.write_text("nameserver 192.168.10.1\n", encoding="utf-8")

            self.assertEqual(
                network.resolve_local_ptr(
                    "192.168.10.22",
                    hosts_path=str(hosts_f),
                    resolv_path=str(resolv_f),
                ),
                "nvr-utama.lan",
            )

            captured_tx: dict[str, bytes] = {}
            target_wire = b"\x07cam-gw1\x03lan\x00"

            class _FakePtrSocket:
                def settimeout(self, _val: float) -> None:
                    return None

                def sendto(self, data: bytes, _addr: object) -> int:
                    captured_tx["id"] = data[:2]
                    return len(data)

                def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
                    resp = (
                        captured_tx["id"]
                        + b"\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00"
                        + b"\x0250\x0210\x03168\x03192\x07in-addr\x04arpa\x00"
                        + b"\x00\x0c\x00\x01\x00\x00\x00\x3c"
                        + struct.pack("!H", len(target_wire))
                        + target_wire
                    )
                    return resp, ("192.168.10.1", 53)

                def close(self) -> None:
                    return None

            with mock.patch.object(network.socket, "socket", return_value=_FakePtrSocket()):
                resolved = network.resolve_local_ptr(
                    "192.168.10.50",
                    hosts_path=str(hosts_f),
                    resolv_path=str(resolv_f),
                )
            self.assertEqual(resolved, "cam-gw1.lan")
        self.assertEqual(socket.getdefaulttimeout(), prev_timeout)

    def test_lab_gateway_tc_update_without_duplicate_filters_and_nft_dedup(self) -> None:
        tc_filter_out = (
            "filter parent 1: protocol ip pref 1 u32\n"
            "filter parent 1: protocol ip pref 1 u32 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:12 not_in_hw\n"
            "  match c0a80a37/ffffffff at 16\n"
        )
        with mock.patch.object(
            lab_gateway.subprocess,
            "run",
            return_value=mock.Mock(returncode=0, stdout=tc_filter_out, stderr=""),
        ):
            self.assertEqual(lab_gateway._find_existing_tc_minor("enp3s0", "192.168.10.55"), 12)
            self.assertIsNone(lab_gateway._find_existing_tc_minor("enp3s0", "192.168.10.99"))

        update_cmds = lab_gateway.build_tc_ratelimit_cmds(
            "enp3s0",
            "192.168.10.55",
            rate_kbps=1500,
            class_minor=12,
            has_htb_root=True,
            add_filters=False,
        )
        self.assertEqual(len(update_cmds), 2)
        self.assertEqual(update_cmds[0][1], "class")
        self.assertEqual(update_cmds[1][1], "qdisc")

        with mock.patch.object(
            lab_gateway.subprocess,
            "run",
            return_value=mock.Mock(
                returncode=0,
                stdout='table inet cctvtools_lab {\n  ip saddr 192.168.10.55 drop comment "cctvtools_lab_192.168.10.55"\n}\n',
                stderr="",
            ),
        ):
            self.assertTrue(lab_gateway._has_nft_isolation_rule("192.168.10.55"))
            self.assertFalse(lab_gateway._has_nft_isolation_rule("192.168.10.56"))

    def test_http_error_closed_in_gemini_and_onvif(self) -> None:
        import io
        import urllib.error
        from cctvtools.utils import gemini_client

        err = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/test",
            403,
            "Forbidden",
            hdrs=None,
            fp=io.BytesIO(b"quota exceeded"),
        )
        close_spy = mock.Mock(wraps=err.close)
        err.close = close_spy  # type: ignore[method-assign]

        with mock.patch.object(gemini_client, "_call_single_gemini_key", side_effect=err):
            ok, msg = gemini_client.test_single_gemini_key("AIzaDummyKeyForTest123")
        self.assertFalse(ok)
        self.assertIn("403", msg)
        close_spy.assert_called_once()


    def test_start_scapy_sniffer_bpf_fallback_and_ip_conflict_resilience(self) -> None:
        from cctvtools.modules import net_troubleshoot

        seen_kwargs: list[dict[str, object]] = []

        class _BpfFailSniffer:
            def __init__(self, **kwargs: object) -> None:
                self.kwargs = kwargs
                self.running = False
                seen_kwargs.append(kwargs)

            def start(self) -> None:
                if "filter" in self.kwargs:
                    raise RuntimeError("cannot set filter: failed to compile filter expression 'arp'")
                self.running = True

            def stop(self) -> None:
                self.running = False

        sniffer = network.start_scapy_sniffer(
            _BpfFailSniffer,
            iface_name="wlan0",
            prn=lambda _pkt: None,
            bpf_filter="arp",
        )
        self.assertTrue(getattr(sniffer, "running"))
        self.assertEqual(len(seen_kwargs), 2)
        self.assertEqual(seen_kwargs[0].get("filter"), "arp")
        self.assertNotIn("filter", seen_kwargs[1])

        # Simulasikan kegagalan total scapy pada Modul 7 -> fallback arping paralel tanpa crash
        fake_scapy_pkg = types.ModuleType("scapy")
        fake_scapy_all = types.ModuleType("scapy.all")

        class _BrokenSniffer:
            def __init__(self, **_kwargs: object) -> None:
                self.running = False

            def start(self) -> None:
                raise RuntimeError("raw socket failed")

        fake_scapy_all.ARP = object  # type: ignore[attr-defined]
        fake_scapy_all.Ether = object  # type: ignore[attr-defined]
        fake_scapy_all.AsyncSniffer = _BrokenSniffer  # type: ignore[attr-defined]
        fake_scapy_all.sendp = lambda *_a, **_k: None  # type: ignore[attr-defined]
        fake_scapy_pkg.all = fake_scapy_all  # type: ignore[attr-defined]

        with (
            mock.patch.dict(sys.modules, {"scapy": fake_scapy_pkg, "scapy.all": fake_scapy_all}),
            mock.patch.object(
                net_troubleshoot,
                "run_arping",
                return_value=(True, ["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]),
            ),
            mock.patch.object(net_troubleshoot, "show_warning"),
        ):
            dups = net_troubleshoot._detect_arp_duplicates("wlan0", ["192.168.1.50"])
        self.assertEqual(
            dups["192.168.1.50"],
            {"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"},
        )

    def test_sadp_pro_l2_frame_checksum_and_parser(self) -> None:
        import struct

        frame = sadp_pro.build_sadp_l2_inquiry("AA:BB:CC:11:22:33", "192.168.1.50", seq=0x11223344)
        self.assertEqual(len(frame), 80)
        self.assertEqual(struct.unpack_from("!H", frame, 12)[0], 0x8033)
        self.assertEqual(frame[14:18], b"\x21\x02\x01\x42")
        self.assertEqual(frame[0x18], sadp_pro.SADP_L2_OP_INQUIRY)
        # Payload inquiry harus ditolak parser respons
        self.assertIsNone(sadp_pro.parse_sadp_l2_packet(frame))

        # Bangun frame balasan L2 0x8033 lengkap (0x160 byte) ala perangkat Hikvision
        resp = bytearray(0x160)
        resp[0:6] = b"\xff" * 6
        resp[6:12] = b"\x28\x57\xbe\xaa\xbb\xcc"
        struct.pack_into("!H", resp, 12, 0x8033)
        resp[14:18] = b"\x21\x02\x01\x42"
        struct.pack_into("!IBBBB", resp, 18, 0x11223344, 6, 4, sadp_pro.SADP_L2_OP_INQUIRY_RESP, 0)
        resp[0x1C:0x22] = b"\x28\x57\xbe\xaa\xbb\xcc"
        resp[0x22:0x26] = bytes([192, 0, 0, 64])
        resp[0x26:0x2C] = b"\xaa\xbb\xcc\x11\x22\x33"
        resp[0x34 : 0x34 + 14] = b"DS-6001HC00001"
        struct.pack_into("!4I", resp, 0x64, 0x0029, 8000, 1, 1)
        resp[0x74 : 0x74 + 9] = b"REV-HW-10"
        resp[0xA4 : 0xA4 + 7] = b"V5.7.10"
        resp[0xD4 : 0xD4 + 7] = b"V4.0.10"
        resp[0x108:0x10C] = bytes([255, 255, 255, 0])
        resp[0x12C] = 0
        resp[0x130:0x134] = bytes([192, 0, 0, 1])
        struct.pack_into("!H", resp, 0x148, 80)
        resp[0x150] = 0
        struct.pack_into("!I", resp, 0x154, 1700000000)

        sadp_zero = bytearray(resp[14 : 14 + 0x42])
        sadp_zero[12:14] = b"\x00\x00"
        struct.pack_into("!H", resp, 0x1A, sadp_pro.sadp_l2_checksum(bytes(sadp_zero)))

        rec = sadp_pro.parse_sadp_l2_packet(bytes(resp))
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.ip, "192.0.0.64")
        self.assertEqual(rec.mac, "28:57:BE:AA:BB:CC")
        self.assertEqual(rec.model, "DS-6001HC")
        self.assertEqual(rec.serial, "DS-6001HC00001")
        self.assertEqual(rec.command_port, "8000")
        self.assertEqual(rec.ipv4_mask, "255.255.255.0")
        self.assertEqual(rec.ipv4_gateway, "192.0.0.1")
        self.assertEqual(rec.http_port, "80")
        self.assertEqual(rec.status, "Belum Aktivasi")

        # Tamper checksum harus menolak paket
        bad = bytearray(resp)
        bad[0x1A] ^= 0xFF
        self.assertIsNone(sadp_pro.parse_sadp_l2_packet(bytes(bad)))

    def test_sadp_pro_multichannel_probes_and_28field_xml_merge(self) -> None:
        probes = sadp_pro.build_sadp_xml_probes()
        self.assertEqual(len(probes), 5)
        self.assertIn((sadp_pro.SADP_MULTICAST_V4, 37020), [(h, p) for h, p, _, _ in probes])
        self.assertIn((sadp_pro.SADP_LOCAL_MULTICAST_V4, 47020), [(h, p) for h, p, _, _ in probes])
        self.assertIn((sadp_pro.SADP_MULTICAST_V6, 37020), [(h, p) for h, p, _, _ in probes])

        # Abaikan echo inquiry klien sendiri
        self.assertIsNone(
            sadp_pro.parse_sadp_xml_device(
                b'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>123</Uuid><Types>inquiry</Types></Probe>',
                "192.168.1.5",
            )
        )

        rich_xml = (
            b'<?xml version="1.0" encoding="utf-8"?><ProbeMatch>'
            b"<Uuid>ABCD</Uuid><Types>inquiry</Types>"
            b"<DeviceType>2827</DeviceType><DeviceDescription>DS-2CD2143G2-I</DeviceDescription>"
            b"<DeviceSN>DS-2CD2143G2-I20240101AAWR998877</DeviceSN>"
            b"<CommandPort>8000</CommandPort><HttpPort>80</HttpPort><HttpsPort>443</HttpsPort>"
            b"<SDKOverTLSPort>8443</SDKOverTLSPort><MAC>28-57-be-11-22-33</MAC>"
            b"<IPv4Address>192.168.1.64</IPv4Address><IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>"
            b"<IPv4Gateway>192.168.1.1</IPv4Gateway><IPv4DHCP>false</IPv4DHCP>"
            b"<SoftwareVersion>V5.7.15</SoftwareVersion><DSPVersion>V7.3</DSPVersion>"
            b"<BootTime>2026-12-01 08:00:00</BootTime><Activated>false</Activated>"
            b"<DeviceLock>false</DeviceLock><SupportHCPlatform>true</SupportHCPlatform>"
            b"<HCPlatformEnable>true</HCPlatformEnable><EZVIZBindStatus>0</EZVIZBindStatus>"
            b"<Salt>ABCDEF123456</Salt><SecurityVersion>1</SecurityVersion>"
            b"</ProbeMatch>"
        )
        rec = sadp_pro.parse_sadp_xml_device(rich_xml, "192.168.1.64", channel="SADP-Mcast-37020")
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.mac, "28:57:BE:11:22:33")
        self.assertEqual(rec.ipv4_mask, "255.255.255.0")
        self.assertEqual(rec.ipv4_gateway, "192.168.1.1")
        self.assertEqual(rec.enhanced_sdk_port, "8443")
        self.assertEqual(rec.dsp_version, "V7.3")
        self.assertEqual(rec.ezviz_bind, "0")
        self.assertEqual(rec.salt, "ABCDEF123456")
        self.assertFalse(rec.is_activated)

        extra = sadp_pro.SadpDeviceRecord(
            ip="192.168.1.64",
            mac="28:57:BE:11:22:33",
            protocol_channel="ISAPI-Probe:80",
            ipv6_address="fe80::1",
        )
        merged = sadp_pro.merge_sadp_records(rec, extra)
        self.assertEqual(merged.ipv6_address, "fe80::1")
        self.assertEqual(merged.serial, "DS-2CD2143G2-I20240101AAWR998877")
        self.assertEqual(merged.protocol_channel, "SADP-Mcast-37020 + ISAPI-Probe:80")

    def test_sadp_pro_cross_subnet_isapi_and_password_policy(self) -> None:
        ok, _ = sadp_pro.validate_hikvision_password("Cctv@2026")
        self.assertTrue(ok)
        self.assertFalse(sadp_pro.validate_hikvision_password("12345")[0])
        self.assertFalse(sadp_pro.validate_hikvision_password("aaaaaaaaaa")[0])
        self.assertFalse(sadp_pro.validate_hikvision_password("admin12345")[0])

        rec = sadp_pro.parse_isapi_probe_responses(
            "10.10.20.64",
            80,
            activate_status_xml='<?xml version="1.0"?><ActivateStatus><Activated>false</Activated></ActivateStatus>',
            session_cap_xml='<?xml version="1.0"?><SessionLoginCap><sessionID>abc</sessionID><salt>S123</salt></SessionLoginCap>',
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.status, "Belum Aktivasi")
        self.assertEqual(rec.salt, "S123")

        class _FakeTcpSock:
            def settimeout(self, _t: float) -> None:
                return None

            def connect_ex(self, addr: tuple[str, int]) -> int:
                return 0 if addr[1] == 80 else 111

            def close(self) -> None:
                return None

        with (
            mock.patch.object(sadp_pro.socket, "socket", return_value=_FakeTcpSock()),
            mock.patch.object(
                sadp_pro,
                "_http_isapi_request",
                side_effect=[
                    (200, "<ActivateStatus><Activated>false</Activated></ActivateStatus>", {}),
                    (404, "", {}),
                ],
            ),
        ):
            hits = sadp_pro.probe_cross_subnet_hosts(["10.10.20.64"])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].ip, "10.10.20.64")
        self.assertEqual(hits[0].status, "Belum Aktivasi")

    def test_sadp_pro_crypto_exchangecode_activate_and_update(self) -> None:
        import base64
        import shutil
        import subprocess

        # Uji enkripsi RSA+AES dengan binary OpenSSL sungguhan jika tersedia di host uji
        if shutil.which("openssl"):
            priv_pem, pub_der_b64 = sadp_pro.generate_rsa_keypair_der_b64(bits=1024)
            pub_der = base64.b64decode(pub_der_b64)
            chal = b"0123456789ABCDEF"
            with tempfile.TemporaryDirectory() as tmpdir:
                pub_path = Path(tmpdir) / "pub.der"
                pub_path.write_bytes(pub_der)
                ct = subprocess.run(
                    [
                        "openssl",
                        "pkeyutl",
                        "-encrypt",
                        "-pubin",
                        "-inkey",
                        str(pub_path),
                        "-keyform",
                        "DER",
                        "-pkeyopt",
                        "rsa_padding_mode:pkcs1",
                    ],
                    input=chal,
                    capture_output=True,
                    check=True,
                ).stdout
            decrypted_chal = sadp_pro.rsa_decrypt_pkcs1_b64(priv_pem, base64.b64encode(ct).decode("ascii"))
            self.assertEqual(decrypted_chal, chal)

            enc_pw_b64 = sadp_pro.encrypt_sadp_activate_password(chal, "Cctv@2026")
            plain_blk = subprocess.run(
                ["openssl", "enc", "-d", "-aes-128-ecb", "-K", chal.hex(), "-nopad"],
                input=base64.b64decode(enc_pw_b64),
                capture_output=True,
                check=True,
            ).stdout
            self.assertEqual(plain_blk[:16], chal)
            self.assertEqual(plain_blk[16:].rstrip(b"\x00"), b"Cctv@2026")

        tok_legacy, bsalt_legacy = sadp_pro.compute_sadp_password_token("Cctv@2026", salt="")
        self.assertFalse(bsalt_legacy)
        self.assertGreater(len(tok_legacy), 10)

        tok_salted, bsalt_salted = sadp_pro.compute_sadp_password_token("Cctv@2026", salt="SALT123")
        self.assertTrue(bsalt_salted)
        upd_xml = sadp_pro.build_sadp_update_xml(
            "28-57-be-11-22-33",
            tok_salted,
            b_salt=True,
            ipv4_address="192.168.1.88",
            ipv4_mask="255.255.255.0",
            ipv4_gateway="192.168.1.1",
            dhcp=False,
        )
        self.assertIn(b'<Password bSalt="true">', upd_xml)
        self.assertIn(b"<IPv4Address>192.168.1.88</IPv4Address>", upd_xml)

        iface = network.InterfaceInfo(name="eth0", operstate="up", is_up=True, ipv4_cidrs=["192.168.1.10/24"])
        dev = sadp_pro.SadpDeviceRecord(
            ip="192.0.0.64",
            mac="28:57:BE:11:22:33",
            activated="false",
            status="Belum Aktivasi",
            raw_fields={"MAC": "28-57-be-11-22-33"},
        )
        with (
            mock.patch.object(sadp_pro, "require_openssl", return_value=True),
            mock.patch.object(sadp_pro, "generate_rsa_keypair_der_b64", return_value=(b"PRIV", "UFVC")),
            mock.patch.object(sadp_pro, "rsa_decrypt_pkcs1_b64", return_value=b"A" * 16),
            mock.patch.object(sadp_pro, "encrypt_sadp_activate_password", return_value="RU5DUFc="),
            mock.patch.object(
                sadp_pro,
                "_send_sadp_transaction",
                side_effect=[{"Code": "RU5DUkFORD=="}, {"Result": "success"}],
            ) as mock_tx,
        ):
            ok_act, msg_act = sadp_pro.activate_hikvision_device(iface, dev, "Cctv@2026")
        self.assertTrue(ok_act)
        self.assertIn("SADP Multicast", msg_act)
        self.assertIn(b"<MAC>28-57-be-11-22-33</MAC>", mock_tx.call_args_list[0].args[1])

        # Uji fallback ISAPI 401 vs 200 pada modify_hikvision_netparam
        dev_active = sadp_pro.SadpDeviceRecord(
            ip="192.168.1.64",
            mac="28:57:BE:11:22:33",
            http_port="80",
            activated="true",
            status="Aktif",
        )
        with (
            mock.patch.object(sadp_pro, "_send_sadp_transaction", return_value={}),
            mock.patch.object(sadp_pro, "_http_isapi_request", return_value=(401, "Unauthorized", {})),
        ):
            ok_401, msg_401 = sadp_pro.modify_hikvision_netparam(
                iface,
                dev_active,
                "WrongPass!",
                new_ip="192.168.1.77",
                new_mask="255.255.255.0",
                new_gateway="192.168.1.1",
            )
        self.assertFalse(ok_401)
        self.assertIn("401", msg_401)

    def test_modul17_non_interactive_vendor_cli_delegation(self) -> None:
        iface = network.InterfaceInfo(name="eth0", operstate="up", is_up=True, ipv4_cidrs=["192.168.1.10/24"])
        sample_rec = sadp_pro.SadpDeviceRecord(
            ip="192.168.1.64",
            mac="28:57:BE:11:22:33",
            model="DS-2CD1023G0E-I",
            serial="DS-1234",
            firmware="V5.7.10",
            activated="false",
            status="Belum Aktivasi",
        )
        st = session.SessionState(non_interactive=True)
        with (
            mock.patch.object(sadp_pro, "choose_interface", return_value=iface),
            mock.patch.object(
                sadp_pro,
                "discover_sadp_multichannel",
                return_value=([sample_rec], [], {"SADP-Mcast-37020": "Aktif"}),
            ),
        ):
            cctv_troubleshoot.run_vendor_discovery(st, iface_name="eth0", listen_sec=2)
        self.assertEqual(len(st.last_cctv_hosts), 1)
        self.assertEqual(st.last_cctv_hosts[0].ip, "192.168.1.64")

    def test_device_cut_parser_identify_and_target_resolution(self) -> None:
        xml = """<nmaprun><host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/>
        <address addr="EC:E7:C2:FD:C9:71" addrtype="mac" vendor="China Mobile Group Device"/>
        <hostnames><hostname name="router.lan" type="PTR"/></hostnames></host>
        <host><status state="up"/><address addr="192.168.1.20" addrtype="ipv4"/>
        <address addr="28:57:BE:AA:BB:CC" addrtype="mac" vendor="Hangzhou Hikvision"/></host>
        <host><status state="down"/><address addr="192.168.1.99" addrtype="ipv4"/></host></nmaprun>"""
        hosts = device_cut.parse_ping_xml(ET.fromstring(xml))
        self.assertEqual([h.ip for h in hosts], ["192.168.1.1", "192.168.1.20"])
        self.assertEqual(hosts[0].mac, "ec:e7:c2:fd:c9:71")
        self.assertEqual(hosts[0].hostname, "router.lan")
        self.assertEqual(hosts[0].vendor, "China Mobile Group Device")

        ports_xml = """<nmaprun><host><address addr="192.168.1.20" addrtype="ipv4"/><ports>
        <port portid="554"><state state="open"/></port><port portid="80"><state state="open"/></port>
        <port portid="22"><state state="closed"/></port></ports></host></nmaprun>"""
        port_map = device_cut.parse_ports_xml(ET.fromstring(ports_xml))
        self.assertEqual(port_map["192.168.1.20"], [80, 554])

        cctv = hosts[1]
        cctv.ports = port_map["192.168.1.20"]
        cctv.device = device_cut.guess_device(cctv)
        self.assertEqual(cctv.device, "CCTV/DVR (RTSP)")

        router = hosts[0]
        router.ports = [80]
        router.device = device_cut.guess_device(router)
        self.assertEqual(router.device, "Web (80)")

        self.assertEqual(device_cut.match_hosts(hosts, "cctv"), [cctv])
        self.assertEqual(device_cut.match_hosts(hosts, "cut hikvision"), [cctv])
        self.assertEqual(device_cut.resolve_target(hosts, "2")[0], cctv)
        self.assertEqual(device_cut.resolve_target(hosts, "192.168.1.20")[0], cctv)
        ip_only, err = device_cut.resolve_target(hosts, "192.168.1.50")
        self.assertEqual((ip_only.ip, ip_only.mac, err), ("192.168.1.50", "unknown", None))
        none, err = device_cut.resolve_target(hosts, "tidak-ada")
        self.assertIsNone(none)
        self.assertIn("Tidak ada perangkat", err or "")
        none, err = device_cut.resolve_target(hosts, "9")
        self.assertIsNone(none)
        self.assertIn("di luar daftar", err or "")

    def test_device_cut_arp_frames_and_active_cut_lifecycle(self) -> None:
        import struct
        iface, local_mac = "eth0", "aa:aa:aa:aa:aa:aa"
        gw_ip, gw_mac = "192.168.1.1", "bb:bb:bb:bb:bb:bb"
        tgt_ip, tgt_mac = "192.168.1.20", "cc:cc:cc:cc:cc:cc"
        cutter = device_cut.ArpCutter(iface, local_mac, tgt_ip, tgt_mac, gw_ip, gw_mac)

        def parse(frame: bytes) -> tuple[str, ...]:
            mac = lambda b: ":".join(f"{x:02x}" for x in b)
            self.assertEqual(frame[12:14], b"\x08\x06")
            self.assertEqual(struct.unpack("!HHBBH", frame[14:22]), (1, 0x0800, 6, 4, 2))
            import socket
            return (
                mac(frame[0:6]), mac(frame[6:12]), mac(frame[22:28]),
                socket.inet_ntoa(frame[28:32]), mac(frame[32:38]),
                socket.inet_ntoa(frame[38:42]),
            )

        to_target, to_gateway = cutter._poison_packets()
        self.assertEqual(parse(to_target), (tgt_mac, local_mac, local_mac, gw_ip, tgt_mac, tgt_ip))
        self.assertEqual(parse(to_gateway), (gw_mac, local_mac, local_mac, tgt_ip, gw_mac, gw_ip))
        r_target, r_gateway = cutter._restore_packets()
        self.assertEqual(parse(r_target), (tgt_mac, gw_mac, gw_mac, gw_ip, tgt_mac, tgt_ip))
        self.assertEqual(parse(r_gateway), (gw_mac, tgt_mac, tgt_mac, tgt_ip, gw_mac, gw_ip))

        class FakeCutter:
            def __init__(self, *args, **kwargs):
                self.args = args
                self.started = False
                self.stopped = False

            def start(self):
                self.started = True

            def stop(self):
                self.stopped = True

        fake_gw_mac = {"192.168.1.1": gw_mac, "192.168.1.20": tgt_mac, "192.168.1.9": local_mac}
        with mock.patch.object(device_cut, "ArpCutter", FakeCutter), \
             mock.patch.object(device_cut, "_is_root", return_value=True), \
             mock.patch.object(device_cut, "_iface_ipv4_cidr", return_value="192.168.1.9/24"), \
             mock.patch.object(device_cut, "_iface_gateway", return_value=gw_ip), \
             mock.patch.object(device_cut, "_iface_mac", return_value=local_mac), \
             mock.patch.object(device_cut, "resolve_host_mac", side_effect=lambda ip, iface=None: fake_gw_mac.get(ip)):
            device_cut.stop_cut()
            c, err = device_cut.start_cut(tgt_ip, iface)
            self.assertEqual(err, "")
            self.assertIsInstance(c, FakeCutter)
            self.assertTrue(c.started)
            self.assertTrue(device_cut.has_active_cut())
            self.assertEqual(device_cut.active_cuts()[0].target_ip, tgt_ip)
            notes = device_cut.stop_cut(iface)
            self.assertTrue(c.stopped)
            self.assertFalse(device_cut.has_active_cut())
            self.assertIn(tgt_ip, notes[0])

            # Guard: gateway & diri sendiri ditolak
            _, err = device_cut.start_cut(gw_ip, iface)
            self.assertIn("gateway", err.lower())
            _, err = device_cut.start_cut("192.168.1.9", iface)
            self.assertIn("sendiri", err.lower())

            # Cut kedua di interface sama otomatis memulihkan cut pertama
            c1, _ = device_cut.start_cut(tgt_ip, iface)
            c2, _ = device_cut.start_cut(tgt_ip, iface)
            self.assertTrue(c1.stopped)
            self.assertFalse(c2.stopped)
            device_cut.stop_cut()

            # Non-root ditolak
        with mock.patch.object(device_cut, "_is_root", return_value=False):
            c, err = device_cut.start_cut(tgt_ip, iface)
        self.assertIsNone(c)
        self.assertIn("root", err.lower())

    def test_device_cut_nmap_scan_and_cli_flags(self) -> None:
        hosts = [
            device_cut.LanHost(ip="192.168.1.9", mac="aa:aa:aa:aa:aa:aa"),
            device_cut.LanHost(ip="192.168.1.20", mac="28:57:be:aa:bb:cc", vendor="Hikvision"),
        ]
        with mock.patch.object(device_cut, "nmap_ping_scan", return_value=hosts), \
             mock.patch.object(device_cut, "nmap_fingerprint_ports", return_value={"192.168.1.20": [80, 554]}), \
             mock.patch.object(device_cut, "lookup_oui_vendor", return_value=None):
            found = device_cut.scan_hosts(iface="eth0", subnet="192.168.1.0/24", local_ip="192.168.1.9")
        self.assertEqual([h.ip for h in found], ["192.168.1.20"])
        self.assertEqual(found[0].device, "CCTV/DVR (RTSP)")
        self.assertEqual(found[0].ports, [80, 554])

        parser = cli_main.build_arg_parser()
        args = parser.parse_args(["--cut", "192.168.1.20", "--cut-iface", "eth0", "--cut-duration", "15"])
        with mock.patch.object(device_cut, "run_device_cut", return_value=True) as mocked:
            self.assertEqual(cli_main.run_cli_mode(args), 0)
        self.assertEqual(mocked.call_args.kwargs, {"target_ip": "192.168.1.20", "duration": 15.0, "iface_name": "eth0"})

        args_auto = parser.parse_args(["--cut"])
        with mock.patch.object(device_cut, "run_device_cut", return_value=True) as mocked_auto:
            self.assertEqual(cli_main.run_cli_mode(args_auto), 0)
        self.assertIsNone(mocked_auto.call_args.kwargs.get("target_ip"))
        self.assertFalse(mocked_auto.call_args.args[0].non_interactive)



if __name__ == "__main__":
    unittest.main()
