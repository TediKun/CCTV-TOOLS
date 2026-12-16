# CCTV TOOLS (`cctvtools`)

All-in-one CLI toolkit berbasis Python 3 + `rich` untuk teknisi CCTV jaringan (Field Engineer) di **Arch Linux**.

## Fitur Utama (30 Modul)

### [A] Deteksi Segmen & Pemetaan IP
1. **Blind Segment Sniffer, Preset Pabrik & Auto-Sync IP:** Passive sniffing Layer 2 (`ARP`, `DHCP`, `mDNS`, `ONVIF`, `LLDP/LLDP-MED` PVID VLAN & daya PoE), **Quick Preset IP Pabrik** (`192.168.1.250/24`, `192.168.0.250/24`, `192.0.0.128/24`), prediksi gateway, Auto-Sync IP aman (uji ARP Duplicate sebelum pasang), Multi-IP alias, dan **Restore 1 Klik** via `NetworkManager` (`nmcli`).
2. **Quick Scan (Subnet):** Peta cepat IP terpakai vs rentang IP kosong (ARP scan lokal / ICMP+TCP lintas VLAN).
3. **Deep CCTV Scan (Subnet):** Scan port CCTV (`80,443,554,8000,8080,37777,34567,8899`) + `http-title` dan badge visual identifikasi perangkat CCTV vs non-CCTV.
4. **Cek 1 IP Spesifik:** Uji ARP probe, ICMP ping, dan quick port scan termasuk deteksi TCP RST (`AMAN / KOSONG` vs `TERPAKAI`).
25. **Baseline Snapshot & Diff (Before vs After):** Simpan snapshot kondisi perangkat proyek ke JSON dan bandingkan kapan saja untuk mendeteksi kamera hilang, perangkat asing baru, perubahan MAC, atau perubahan port.
27. **Identifikasi Perangkat LAN (OUI + mDNS + NetBIOS):** Identifikasi merek perangkat (memanfaatkan OUI tabel lokal/sistem), hostname **mDNS** (`_workstation`, `_airplay`, `_googlecast`, `_homekit`, `_rtsp`), **NetBIOS (UDP 137)**, reverse PTR, dan klasifikasi kategori host dalam satu segmen.

### [B] Troubleshooting CCTV
5. **ONVIF / Broadcast Discovery:** Multicast WS-Discovery (`239.255.255.250:3702`) pada interface terpilih.
6. **RTSP Stream Check (+ `ffprobe` & Snapshot):** Uji respons RTSP (`OPTIONS` pada port `554` + path vendor umum), serta inspeksi **Codec (H.264/H.265), Resolusi, FPS, Bitrate** dan ambil snapshot `.jpg` via `ffprobe`/`ffmpeg`.
17. **Discovery Vendor (Hikvision SADP & Dahua):** Kirim probe Hikvision SADP (`UDP 37020`) & Dahua DHDiscover (`UDP 37810`) termasuk untuk kamera baru yang belum aktivasi / ONVIF belum nyala.
18. **Audit Sinkronisasi Jam Kamera (NTP):** Mengecek waktu UTC kamera (`GetSystemDateAndTime`, HTTP/RTSP `Date`) untuk mendeteksi jam melenceng.
23. **ONVIF Mass Configurator & URI Extractor:** Ambil **Main & Sub Stream RTSP URI + Snapshot URI**, sinkronkan jam banyak kamera sekaligus (`SetSystemDateAndTime`), dan **Remote Reboot** (`SystemReboot`) dengan autentikasi WS-Security PasswordDigest / HTTP Digest.

### [C] Troubleshooting Jaringan & Fisik Kabel
7. **Deteksi IP Conflict (ARP Duplicate):** Mendeteksi >1 MAC address memakai IP yang sama pada 1 IP atau seluruh subnet.
8. **Multi-Ping Monitor (Live Watchdog):** Pantauan real-time status UP/DOWN, latency Min/Avg/Max, Packet Loss, dan jumlah putus (berhenti dengan `Ctrl+C`, ringkasan statistik tanpa log panjang).
9. **Cek DHCP Server & Pool:** Deteksi DHCP server aktif lewat `broadcast-dhcp-discover`.
10. **Cek Fisik Kabel (`ethtool`) & Jalur:** Cek link, speed (`10/100/1000Mb/s`), duplex (`Full`/`Half`), **error counter (`ethtool -S` CRC/Frame/Drop)**, gateway, NVR, internet (`8.8.8.8`), serta resolusi DNS cloud P2P.
19. **Deteksi Broadcast Storm & PoE/VLAN LLDP:** Mengukur laju paket broadcast/ARP (`pps`) untuk mendeteksi *switching loop* serta menampilkan informasi switch/VLAN PVID/daya PoE dari frame LLDP-MED.
24. **Diagnostik Jalur Lanjutan (MTU, Traceroute & `iperf3`):** Uji Path MTU (PMTUD anti-fragmentasi), jejak hop rute ke NVR/server (via `traceroute` atau fallback `ping -t`), dan opsi uji throughput `iperf3`.
28. **Live LAN Device Watcher:** Pantau perangkat baru masuk, keluar (`OFFLINE`), kembali aktif, atau perubahan MAC pada subnet secara berkala (*real-time*) dengan ringkasan tanpa banjir log.

### [D] Audit Keamanan & Hardening Jaringan
11. **Audit Port Tidak Aman:** Cek port `21/TCP`, `22/TCP`, `23/TCP`, `69/UDP`, `161/UDP`.
12. **Cek Autentikasi RTSP & ONVIF:** Pengujian menyeluruh RTSP `DESCRIBE` (root + path vendor) dan ONVIF `GetDeviceInformation` / `GetProfiles` / `GetStreamUri` tanpa kredensial.
13. **Cek Eksposur UPnP:** Audit `UDP 1900` (`upnp-info`).
14. **Audit Enkripsi SSL/TLS:** Audit port `443, 8443` (`ssl-enum-ciphers`) untuk mendeteksi `SSLv3`, `TLSv1.0`, `TLSv1.1`.
15. **Inventaris Versi Service & Firmware:** Kumpulan produk/versi service siap ekspor ke CSV.
16. **Cek Segmentasi / Isolasi Jaringan:** Uji firewall isolasi antar VLAN/subnet (`TERISOLASI` vs `TEMBUS`).
29. **ARP Guard / Anti-Spoof Defender:** Pemantauan pasif anomali ARP (*gateway MAC spoof*, perubahan IP-MAC, banjir ARP reply) serta opsi kunci entri ARP statis lokal (`nud permanent`) & pemulihannya.
30. **Gateway Lab: Firewall & QoS Lokal (`nftables` / `tc`):** Pembatasan bandwidth (`tc` HTB) dan isolasi forwarding IP (`nftables` tabel terisolasi `cctvtools_lab`) khusus ketika laptop difungsikan sebagai router/gateway lab sementara yang sah, lengkap dengan pembersihan 1 klik.

### [E] Perencanaan, Serah Terima & AI
20. **Kalkulator Storage HDD & Bandwidth NVR:** Hitung estimasi kebutuhan kapasitas HDD (`TB` label pabrikan & `TiB` terbaca NVR) serta rekomendasi uplink switch (bisa memakai rata-rata bitrate hasil `ffprobe`).
26. **Perencana Alokasi IP Otomatis (IP Plan Builder):** Menyusun tabel rencana IP NVR & kamera dari IP kosong aman (menghindari IP terpakai & pool DHCP) siap ekspor ke CSV.
21. **Export Rekap Gabungan Serah Terima (BAST):** Gabungkan seluruh hasil modul dalam sesi menjadi satu laporan `.md` dan/atau `.html` siap cetak (dengan opsi Ringkasan Eksekutif AI Gemini).
22. **AI Field Advisor & Kelola Gemini API Key:** Analisis otomatis hasil scan/audit sesi, tanya gejala lapangan, identifikasi banner/firmware, dan manajemen multi API key Gemini dengan *auto-failover* saat kuota habis (`HTTP 429`).

---

## Instalasi di Arch Linux

### Cara Otomatis (Direkomendasikan)
```bash
chmod +x install.sh
./install.sh
```
Installer akan:
- Memeriksa dan menginstal paket sistem Arch wajib (`python`, `nmap`, `iproute2`, `iputils`, `ethtool`, `tcpdump`, `networkmanager`) serta menawarkan paket opsional `ffmpeg` (`ffprobe`/snapshot), `traceroute` (jejak rute), `iperf3` (uji bandwidth), dan `nftables` (isolasi Gateway Lab).
- Membuat virtual environment terisolasi di `/opt/cctvtools/venv` (menghindari error PEP 668 *externally-managed-environment*).
- Memasang perintah global `cctvtools` di `/usr/local/bin/cctvtools`.

### Cara Manual (Virtual Environment)
```bash
sudo pacman -S --needed python nmap iproute2 iputils ethtool tcpdump networkmanager
# Opsional (untuk snapshot/ffprobe, traceroute, iperf3, Gateway Lab firewall):
# sudo pacman -S --needed ffmpeg traceroute iperf3 nftables
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

---

## Penggunaan

### Mode Interaktif
Jalankan dari direktori mana saja:
```bash
cctvtools
```
Aplikasi otomatis mendeteksi bila dijalankan tanpa hak `root` dan meminta autentikasi `sudo`.

### Mode Cepat CLI (Non-Interaktif)
```bash
cctvtools --quick 192.168.1.0/24 --export csv
cctvtools --deep 192.168.1.0/24
cctvtools --check-ip 192.168.1.50
cctvtools --onvif enp3s0
cctvtools --vendor
cctvtools --cable enp3s0
cctvtools --compare-baseline gudang_a
cctvtools --lan-id 192.168.1.0/24
cctvtools --watch-lan 192.168.1.0/24
cctvtools --arp-guard enp3s0
cctvtools --check-deps
```

### Laporan Ekspor
Di akhir setiap modul, Anda dapat memilih menyimpan laporan ke **CSV** atau **TXT**, serta membuat rekap gabungan **MD/HTML** lewat Menu `[21]`. Seluruh file otomatis disimpan di direktori user asli Anda:
```text
~/cctvtools_reports/
```

### Konfigurasi Gemini API Key (Opsional, Multi-Key Failover)
Semua fitur jaringan, CCTV, dan keamanan (`1`–`21` & `23`–`30`) berjalan 100% offline tanpa API key. Jika ingin memakai fitur AI Gemini (Menu `[22]` & ringkasan eksekutif di Menu `[21]`):
- **Cara Termudah (Dari Dalam Tool):** Buka **Menu [22] -> [4] Kelola Gemini API Key & Model**, lalu masukkan 1 atau beberapa API key (dipisah koma). Key disimpan aman di `~/.config/cctvtools/gemini.json` (`chmod 600`).
- **Via `.env` / Environment:** Salin [.env.example](.env.example) menjadi `~/.config/cctvtools/.env` (atau `./.env`) dan isi `GEMINI_API_KEYS=key1,key2,...`.

Jika salah satu key terkena limit (`HTTP 429`), `cctvtools` otomatis beralih ke key berikutnya.

---

## Pengujian Unit

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
