# Product Requirements Document (PRD): CCTV TOOLS (`cctvtools`)

**Versi:** 1.0  
**Target Platform:** Arch Linux (Terminal CLI)  
**Bahasa Pemrograman:** Python 3  
**Target Pengguna:** Teknisi CCTV Jaringan (Field Engineer)  
**Tujuan Dokumen:** Spesifikasi teknis lengkap yang siap dieksekusi oleh AI Coding Agent untuk membangun aplikasi CLI `cctvtools`.

---

## 1. Latar Belakang & Masalah
Teknisi CCTV jaringan di lapangan sering menghadapi kendala saat melakukan instalasi atau *troubleshooting* di lingkungan jaringan campuran (digunakan bersama divisi lain):
1. Tidak mengetahui daftar IP yang masih kosong secara akurat (ping biasa sering meleset karena perangkat kantor memblokir ICMP).
2. Sering dicolok ke switch "buta" di mana klien tidak mengetahui segmen IP jaringan yang berjalan.
3. Risiko bentrok IP (*IP conflict*) dengan perangkat divisi lain atau masuk ke dalam *pool* DHCP.
4. Kesulitan membedakan perangkat CCTV eksisting dengan PC/printer/router divisi lain, serta memverifikasi kualitas fisik kabel dan keamanan dasar instalasi sebelum serah terima.

**Solusi:** Membangun *all-in-one CLI toolkit* bernama **CCTV TOOLS** (dipanggil melalui perintah `cctvtools` di terminal Arch Linux) berbasis Python 3 + `rich` yang membungkus `nmap` dan utilitas jaringan Linux lainnya secara terstruktur, cepat, dan mudah dibaca di lapangan.

---

## 2. Arsitektur & Stack Teknis

### 2.1 Dependensi Sistem (Arch Linux - `pacman`)
AI Agent harus memastikan atau menyediakan skrip pengecekan untuk paket-paket berikut:
* `python` (Python 3.10+)
* `nmap` (Engine utama pemindaian jaringan & NSE scripts, output diparsing via XML `-oX -`)
* `iproute2` (`ip addr`, `ip route` untuk manajemen interface & IP alias)
* `iputils` / `arping` (Deteksi konflik IP & ping)
* `ethtool` (Pengecekan fisik link speed & duplex kabel LAN)
* `tcpdump` (Sniffing pasif Layer 2 untuk deteksi segmen buta)
* `networkmanager` (`nmcli` untuk fitur restore konfigurasi jaringan ke profil semula)

### 2.2 Dependensi Python (`pip` / `venv`)
* `rich` (UI terminal: tabel berwarna, panel header, *progress bar*, *live display*)
* `scapy` (Opsional/pendamping untuk sniffing paket Layer 2, WS-Discovery/ONVIF, dan ARP probe)
* `python-nmap` atau parsing langsung `xml.etree.ElementTree` dari `subprocess` `nmap -oX -` (Parsing XML langsung lebih disarankan agar stabil dan minim error).

### 2.3 Hak Akses & Instalasi CLI
* **Auto-Sudo Check:** Saat `cctvtools` dijalankan tanpa hak `root`, script otomatis mendeteksi (`os.geteuid() != 0`) dan menjalankan ulang dirinya dengan `sudo` (atau meminta autentikasi `sudo` di awal).
* **Global Command:** Dikemas dengan `pyproject.toml` / `setup.py` (atau *symlink* ke `/usr/local/bin/cctvtools`) sehingga pengguna cukup mengetik `cctvtools` dari direktori mana saja di terminal.

---

## 3. Antarmuka Pengguna (CLI UX)

### 3.1 Header Auto-Discovery Topologi
Setiap kali `cctvtools` dibuka, bagian atas layar selalu menampilkan panel informasi topologi saat ini secara otomatis:
* **Interface Aktif:** Nama interface (misal `enp3s0` / `eth0`) & status link (`UP`/`DOWN`).
* **IP Laptop & Subnet:** Alamat IP saat ini beserta CIDR (misal `192.168.1.45/24`).
* **Gateway Default:** Alamat IP gateway aktif.
* **Indikasi VLAN / Rute Lain:** Daftar subnet lain yang terbaca dari tabel routing (`ip route`).

### 3.2 Struktur Menu Utama
Navigasi menggunakan angka (`1`–`16`, `0` untuk keluar) dengan pengelompokan 4 kategori:
* **[A] Deteksi Segmen & Pemetaan IP**
* **[B] Troubleshooting CCTV**
* **[C] Troubleshooting Jaringan & Fisik Kabel**
* **[D] Audit Keamanan & Hardening Jaringan**

### 3.3 Fitur Global: Export Laporan Opsional (`y/n`)
* Di setiap akhir eksekusi modul scan/cek, tampilkan prompt: `Simpan hasil ke file? (y/n)`.
* Jika pengguna memilih `y`:
  * Tanyakan format: `[1] CSV` atau `[2] TXT` (default: CSV).
  * Simpan otomatis di folder `./cctvtools_reports/` dengan format nama: `cctvtools_<nama_modul>_<target>_<YYYYMMDD_HHMMSS>.<ext>`.

---

## 4. Spesifikasi Fungsional Detail

### Kategori A: Deteksi Segmen & Pemetaan IP

#### 1. Blind Segment Sniffer & Auto-Sync IP
* **Tujuan:** Mengetahui segmen jaringan saat laptop dicolok ke switch asing tanpa info IP, lalu menyinkronkan IP laptop secara aman.
* **Alur Kerja:**
  1. Memilih interface LAN target (otomatis jika hanya 1 yang `UP`).
  2. Menjalankan *passive sniffing* selama 10–15 detik (bisa diatur) menangkap paket broadcast Layer 2: ARP, DHCP, mDNS, ONVIF, LLDP/CDP.
  3. Mengelompokkan segmen IP yang terdeteksi (misal `10.20.30.0/24`) dan memprediksi Gateway (IP yang paling sering dicari di paket ARP).
  4. Menampilkan daftar segmen yang ditemukan dan meminta pengguna memilih segmen yang ingin diikuti.
  5. **Auto-Sync Aman:** Mencari kandidat IP kosong di ujung atas subnet (misal `.250`–`.254`), melakukan uji *ARP Duplicate* untuk memastikan 100% kosong, lalu menambahkannya ke interface via `ip addr add <IP>/<CIDR> dev <iface>`.
  6. **Multi-IP (IP Alias):** Mendukung penambahan lebih dari 1 segmen sekaligus di satu port LAN (misal segmen kantor + segmen default kamera `192.168.1.x`).
  7. **Restore 1 Klik:** Sub-opsi untuk menghapus semua IP sementara dan mengembalikan interface ke pengaturan semula (DHCP / `nmcli`).

#### 2. Quick Scan (Subnet)
* **Tujuan:** Mendapatkan peta IP Terpakai vs IP Kosong secepat mungkin.
* **Target:** Opsi pilih subnet lokal (auto-detect) atau input manual CIDR (untuk lintas VLAN).
* **Engine:** `nmap -sn -PR -oX - <target>` (ARP scan untuk lokal, fallback ICMP/TCP ping untuk lintas subnet).
* **Output:**
  * Ringkasan: Total IP, Jumlah Terpakai, Jumlah Kosong.
  * Tabel IP Terpakai: `IP` | `MAC Address` | `Vendor (OUI)`.
  * Daftar IP Kosong: Dikelompokkan per rentang agar ringkas (contoh: `192.168.1.10 - 192.168.1.25`, `192.168.1.40`).

#### 3. Deep CCTV Scan (Subnet)
* **Tujuan:** Pemetaan menyeluruh sekaligus identifikasi jenis/model perangkat (CCTV vs PC/Router/Printer).
* **Engine:** `nmap -sV --script http-title -p 80,443,554,8000,8080,37777,34567,8899 -oX - <target>`.
* **Output:**
  * Tabel Perangkat: `IP` | `MAC` | `Vendor` | `Indikasi Perangkat / Model (dari HTTP Title/Banner)` | `Port Terbuka`.
  * Penanda visual (*badge* warna) untuk perangkat yang teridentifikasi sebagai CCTV (Hikvision, Dahua, Uniview, Axis, dll).
  * Daftar IP Kosong (dikelompokkan per rentang).

#### 4. Cek 1 IP Spesifik
* **Tujuan:** Validasi cepat satu alamat IP sebelum disetel ke kamera baru.
* **Proses:** Jalankan ARP probe (`arping`), ICMP ping, dan quick port scan pada 1 IP tersebut.
* **Output:** Status tegas **`AMAN / KOSONG`** (hijau) atau **`TERPAKAI`** (merah, lengkap dengan MAC, Vendor, dan port terbuka).

---

### Kategori B: Troubleshooting CCTV

#### 5. ONVIF / Broadcast Discovery
* **Tujuan:** Menemukan kamera baru (IP default pabrik / beda subnet) mirip SADP Tool / ConfigTool versi terminal.
* **Proses:** Mengirim paket UDP multicast WS-Discovery (`239.255.255.250:3702`) melalui interface aktif dan mendengarkan respons XML selama 5–10 detik.
* **Output:** Tabel berisi `IP Kamera`, `MAC (jika terbaca)`, `Manufacturer / Model`, dan `XAddrs (URL ONVIF)`.

#### 6. RTSP Stream Check
* **Tujuan:** Memastikan layanan *video streaming* kamera merespons, bukan sekadar port `554` terbuka.
* **Input:** 1 IP kamera atau daftar IP hasil scan sebelumnya.
* **Proses:** Membuka koneksi TCP ke port `554` dan mengirim request `OPTIONS rtsp://<ip>:554/ RTSP/1.0`.
* **Output:** Status respons RTSP (`200 OK`, `401 Unauthorized`, `Timeout`, atau `Refused`) beserta header `Server` / `Public` methods.

---

### Kategori C: Troubleshooting Jaringan & Fisik Kabel

#### 7. Deteksi IP Conflict (ARP Duplicate)
* **Tujuan:** Mendeteksi apakah ada 2 perangkat berbeda (2 MAC berbeda) yang menggunakan 1 IP yang sama.
* **Proses:** Menggunakan `arping -D` atau `scapy` mengirim ARP request berulang ke IP target (atau seluruh subnet) dan mencatat semua MAC unik yang merespons.
* **Output:** Peringatan merah jika ditemukan >1 MAC untuk 1 IP, lengkap dengan daftar MAC & Vendor yang bentrok.

#### 8. Multi-Ping Monitor (Live Watchdog)
* **Tujuan:** Memantau kestabilan banyak kamera/NVR secara *real-time* untuk mendeteksi kabel *intermittent* atau PoE tidak stabil.
* **Input:** Daftar IP (input manual dipisah koma, atau load dari file `.txt`).
* **Output:** Tabel *live-updating* (`rich.live.Live`) yang menampilkan `IP` | `Status (UP/DOWN)` | `Latency (ms)` | `Min/Avg/Max` | `Packet Loss (%)` | `Total Terputus`. Berhenti dengan `Ctrl+C` lalu menawarkan opsi export log.

#### 9. Cek DHCP Server & Pool
* **Tujuan:** Mengetahui keberadaan DHCP server dan rentang IP-nya agar IP statis CCTV tidak masuk ke *pool* DHCP.
* **Engine:** `nmap --script broadcast-dhcp-discover -e <interface> -oX -`.
* **Output:** IP DHCP Server, Subnet Mask, Router/Gateway, DNS Server, Lease Time, dan indikasi IP yang ditawarkan.

#### 10. Cek Fisik Kabel (`ethtool`) & Jalur
* **Tujuan:** Mendiagnosis masalah fisik kabel RJ45/tarikan dan konektivitas jalur ke NVR/Internet.
* **Proses:**
  1. Menjalankan `ethtool <interface>` untuk membaca `Link detected`, `Speed` (1000Mb/s vs 100Mb/s vs 10Mb/s), dan `Duplex` (Full vs Half). Memberikan peringatan kuning/merah jika terdeteksi `Half Duplex` atau turun ke `10Mb/s`.
  2. Cek ping & latency ke Gateway, NVR (opsional input IP), DNS publik (`8.8.8.8`), dan resolusi domain (untuk memastikan layanan P2P/Cloud seperti Hik-Connect/DMSS bisa tembus internet).

---

### Kategori D: Audit Keamanan & Hardening Jaringan
*(Catatan: Semua fitur di kategori ini bersifat defensif/audit pasif & ringan untuk keperluan hardening instalasi).*

#### 11. Audit Port Tidak Aman
* **Proses:** Scan port layanan warisan/tidak terenkripsi (`21` FTP, `22` SSH, `23` Telnet, `69` TFTP, `161` SNMP) pada target subnet/IP.
* **Output:** Daftar perangkat yang membuka port berisiko beserta rekomendasi tindakan (misal: *"Nonaktifkan Telnet di menu konfigurasi kamera"*).

#### 12. Cek Autentikasi RTSP & ONVIF
* **Proses:** Mengirim request RTSP `DESCRIBE` dan ONVIF `GetDeviceInformation` tanpa kredensial ke perangkat CCTV yang terdeteksi.
* **Output:**
  * **AMAN (Hijau):** Perangkat merespons `401 Unauthorized` (wajib login).
  * **BERISIKO (Merah):** Perangkat merespons `200 OK` / memberikan data tanpa autentikasi.

#### 13. Cek Eksposur UPnP
* **Engine:** `nmap -sU -p 1900 --script upnp-info -oX - <target>`.
* **Output:** Daftar perangkat/NVR/router yang mengaktifkan UPnP beserta layanan yang diekspos, agar teknisi bisa menonaktifkannya jika tidak diperlukan.

#### 14. Audit Enkripsi SSL/TLS
* **Engine:** `nmap -p 443,8443 --script ssl-enum-ciphers -oX - <target>`.
* **Output:** Status dukungan HTTPS dan peringatan jika perangkat masih menggunakan protokol usang (`SSLv3`, `TLSv1.0`, `TLSv1.1`).

#### 15. Inventaris Versi Service & Firmware
* **Proses:** Mengumpulkan seluruh data `product`, `version`, dan `extrainfo` dari hasil service detection `nmap` dan banner HTTP/RTSP.
* **Output:** Tabel inventaris rapi (`IP` | `Vendor` | `Service` | `Versi Terdeteksi`) yang siap diekspor ke CSV untuk pengecekan *update firmware* resmi vendor.

#### 16. Cek Segmentasi / Isolasi Jaringan
* **Tujuan:** Memastikan aturan *firewall* isolasi antar VLAN/subnet berjalan dengan baik.
* **Input:** Subnet/IP tujuan (misal subnet server kantor atau divisi lain).
* **Proses:** Menguji keterjangkauan (TCP connect scan ringan pada port umum seperti `80, 443, 445, 3389, 22`) dari jaringan CCTV saat ini ke subnet tujuan.
* **Output:** Laporan apakah jalur **TERISOLASI (Aman)** atau **TEMBUS (Perlu perbaikan aturan firewall)**.

---

## 5. Struktur Direktori Proyek yang Disarankan

```text
cctvtools/
├── pyproject.toml              # Konfigurasi paket & entry point CLI 'cctvtools'
├── requirements.txt            # Daftar dependensi Python (rich, scapy)
├── README.md                   # Panduan instalasi di Arch Linux & cara pakai
└── src/
    └── cctvtools/
        ├── __init__.py
        ├── main.py             # Entry point, auto-sudo check, menu utama & header
        ├── utils/
        │   ├── network.py      # Auto-discovery interface, IP, gateway, routing
        │   ├── nmap_parser.py  # Wrapper subprocess nmap & parser XML
        │   └── exporter.py     # Prompt y/n dan generator file CSV / TXT
        └── modules/
            ├── segment_sniffer.py  # Modul 1: Blind sniffer, auto-sync IP, restore
            ├── ip_scanner.py       # Modul 2, 3, 4: Quick, Deep CCTV, Single IP
            ├── cctv_troubleshoot.py# Modul 5, 6: ONVIF discovery, RTSP check
            ├── net_troubleshoot.py # Modul 7, 8, 9, 10: Conflict, Watchdog, DHCP, Ethtool
            └── security_audit.py   # Modul 11-16: Audit port, auth, UPnP, TLS, isolasi
```

---

## 6. Kriteria Penerimaan (Acceptance Criteria)
1. Perintah `cctvtools` dapat dijalankan dari terminal Arch Linux mana saja dan otomatis menangani kebutuhan `sudo`.
2. Jika ada dependensi sistem yang belum terpasang (misal `ethtool` atau `arping`), aplikasi menampilkan pesan error yang jelas beserta perintah `sudo pacman -S <paket>` untuk menginstalnya.
3. Penekanan `Ctrl+C` saat proses scan berlangsung tidak membuat aplikasi *crash* dengan *traceback* Python, melainkan kembali dengan rapi ke menu utama.
4. Fitur **Blind Segment Sniffer & Auto-Sync IP** wajib menyediakan opsi **Restore** agar konfigurasi jaringan laptop tidak tertinggal dalam kondisi statis/alias setelah selesai bekerja.
5. Setiap modul mendukung opsi export opsional (`y/n`) ke `.csv` atau `.txt`.