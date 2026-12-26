# CCTV TOOLS (`cctvtools`)

All-in-one CLI toolkit berbasis Python 3 + `rich` + `scapy` untuk teknisi CCTV jaringan (**Field Engineer**) di **Arch Linux**.

Dirancang khusus untuk kebutuhan lapangan:
- **Auto-elevate `sudo`** untuk pemindaian Layer 2 / ARP / `ethtool` / `tc` / `nftables` (tetap menulis laporan dengan kepemilikan user asli, bukan `root`).
- **Header Topologi Real-time** yang otomatis mendeteksi interface aktif, IP/subnet laptop, gateway default, indikasi VLAN, serta ringkasan cache sesi.
- **Berbagi Cache Sesi Antar-Modul:** Hasil scan dari Modul 2/3/5/17/27 otomatis dapat dipakai langsung oleh modul pemeriksaan RTSP, audit keamanan, NTP, kalkulator NVR, IP plan, maupun AI Advisor tanpa input ulang IP.
- **Safety Cleanup Otomatis saat Keluar (`[0]`):** Menawarkan pemulihan 1 klik apabila masih ada IP sementara (Modul 1), entri ARP statis (Modul 29), cut ARP aktif (Modul 31), atau aturan Gateway Lab (Modul 30) yang aktif.

---

## Ringkasan Kategori Menu (1–31)

| Kategori | Nomor Modul |
| --- | --- |
| **[A] Deteksi Segmen & Pemetaan IP** | `[1]`, `[2]`, `[3]`, `[4]`, `[25]`, `[27]` |
| **[B] Troubleshooting CCTV** | `[5]`, `[6]`, `[17]`, `[18]`, `[23]` |
| **[C] Troubleshooting Jaringan & Fisik Kabel** | `[7]`, `[8]`, `[9]`, `[10]`, `[19]`, `[24]`, `[28]` |
| **[D] Audit Keamanan & Hardening Jaringan** | `[11]`, `[12]`, `[13]`, `[14]`, `[15]`, `[16]`, `[29]`, `[30]`, `[31]` |
| **[E] Perencanaan, Serah Terima & AI** | `[20]`, `[21]`, `[22]`, `[26]` |

---

## Penjelasan Detail Setiap Tool (Nomor 1–31)

### `[1]` Blind Segment Sniffer, Preset Pabrik & Auto-Sync IP `[A]`
- **Fungsi:** Mengetahui segmen IP jaringan/kamera asing tanpa perlu menebak subnet terlebih dahulu, menyuntikkan IP laptop agar satu segmen dengan kamera baru, lalu memulihkan konfigurasi semula setelah selesai.
- **Kebutuhan:** `ip`, `arping`; opsional `scapy` (untuk sniffing pasif L2) & `nmcli` (`NetworkManager`).
- **Detail Sub-menu & Cara Kerja:**
  - **`[1]` Blind Segment Sniffer & Auto-Sync IP:** Menangkap paket Layer 2 secara pasif (`ARP`, `DHCP`, `mDNS` `224.0.0.251:5353`, `ONVIF/WSD` `239.255.255.250:3702`, `SSDP` `1900`) serta mendekode frame **LLDP / LLDP-MED / CDP** (`0x88CC` / `01:00:0c:cc:cc:cc`) untuk menampilkan nama switch, port, **VLAN PVID**, dan **daya PoE (Watt)**. Segmen yang terdeteksi diurutkan (mengutamakan segmen yang sudah satu jaringan dengan laptop), memprediksi gateway dari DHCP Router / target ARP terbanyak, lalu menguji kandidat IP ujung atas lewat **uji ganda ARP (`arping -D` + Scapy ARP)** sebelum menambahkannya ke interface lewat `ip addr add` tanpa mengganggu gateway default internet yang aktif.
  - **`[2]` Quick Preset IP Segmen Pabrik:** Menambahkan IP alias siap pakai untuk bench-test kamera baru: `192.168.1.250/24` (Hikvision/Dahua/Uniview), `192.168.0.250/24` (Generic/TP-Link/Router), `192.0.0.128/24` (Hikvision lawas / recovery), atau semua sekaligus (tetap dicek konflik ARP lebih dulu).
  - **`[3]` Tambah IP Alias Manual:** Menambahkan IP alias pada CIDR tertentu tanpa sniffing (mendukung multi-IP alias pada satu port).
  - **`[4]` Restore 1 Klik:** Menghapus seluruh IP sementara dan rute sementara sesi dari interface, lalu memulihkan profil `NetworkManager` / DHCP (`nmcli connection up` / `device reapply` / `device connect`).
- **Ekspor:** CSV / TXT daftar segmen terdeteksi ke `~/cctvtools_reports/`.

### `[2]` Quick Scan (Subnet) `[A]`
- **Fungsi:** Pemetaan cepat alamat IP yang sedang **Terpakai** vs daftar rentang IP **Kosong** dalam suatu subnet.
- **Kebutuhan:** `nmap`, `ip` | **CLI Cepat:** `cctvtools --quick [CIDR]`.
- **Cara Kerja:** Jika subnet satu segmen lokal dengan laptop, menggunakan ARP scan (`nmap -sn -PR`). Jika lintas subnet/VLAN, otomatis beralih ke probe ICMP + TCP port umum CCTV (`nmap -sn -PE -PS80,443,554,8000,37777`). IP yang tidak terpakai diringkas menjadi rentang rapi (mis. `.10 - .24`) dan hasil host langsung mengisi cache sesi.
- **Ekspor:** CSV / TXT daftar host terpakai beserta rentang IP kosong.

### `[3]` Deep CCTV Scan (Subnet) `[A]`
- **Fungsi:** Mengidentifikasi perangkat kamera/NVR secara lebih akurat di dalam subnet beserta port dan judul web-nya.
- **Kebutuhan:** `nmap`, `ip` | **CLI Cepat:** `cctvtools --deep [CIDR]`.
- **Cara Kerja:** Memindai port layanan CCTV (`80, 443, 554, 8000, 8080, 37777, 34567, 8899`) memakai `nmap -sV --script http-title --version-intensity 3 -T4`. Perangkat otomatis diberi lencana **`CCTV`** atau **`NON-CCTV`** berdasarkan MAC OUI vendor, kata kunci produk/banner kamera/NVR, dan port signifikan CCTV, lengkap dengan indikasi model (`http-title`), daftar port terbuka, serta kapasitas IP kosong.
- **Ekspor:** CSV / TXT inventaris perangkat + rentang IP kosong.

### `[4]` Cek 1 IP Spesifik `[A]`
- **Fungsi:** Memastikan 1 kandidat alamat IP statis benar-benar aman/kosong sebelum dipasang ke kamera atau NVR baru, termasuk perangkat yang memblokir ping ICMP.
- **Kebutuhan:** `nmap` | **CLI Cepat:** `cctvtools --check-ip IP`.
- **Cara Kerja:** Melakukan 3 lapis verifikasi: **ARP Probe** (`arping`, bila satu segmen), **ICMP Ping**, dan **TCP Port Scan** (`nmap -Pn -sV -p 21,22,23,80,443,554,8000,8080,8443,37777,34567,8899`). Jika kamera/host menolak ping tetapi membalas port tertutup (**TCP RST**), status tetap dilaporkan sebagai **`TERPAKAI`** (bukan false-free).
- **Ekspor:** CSV / TXT status IP, ARP, ICMP, MAC, OUI vendor, dan port terbuka.

### `[5]` ONVIF / Broadcast Discovery (3702) `[B]`
- **Fungsi:** Menemukan kamera/NVR yang mendukung protokol ONVIF pada jaringan Layer 2 interface terpilih.
- **CLI Cepat:** `cctvtools --onvif [IFACE]`.
- **Cara Kerja:** Mengirim paket multicast SOAP **WS-Discovery Probe** (`dn:NetworkVideoTransformer`) ke `239.255.255.250:3702` selama 3–20 detik (default 6 detik). Mengekstrak IP kamera, MAC (dilengkapi fallback `arping` bila satu subnet), Manufacturer/Model, dan **XAddrs** (URL endpoint ONVIF) lalu menyimpannya ke cache sesi untuk Modul 12, 18, dan 23.
- **Ekspor:** CSV / TXT daftar kamera ONVIF & XAddrs.

### `[6]` RTSP Stream Check (+ `ffprobe` & Snapshot) `[B]`
- **Fungsi:** Menguji ketersediaan layanan video RTSP pada satu atau banyak kamera sekaligus serta menganalisis codec dan resolusi stream sebenarnya.
- **Kebutuhan Opsional:** `ffmpeg` & `ffprobe`.
- **Cara Kerja:** Mengirim TCP `RTSP OPTIONS` ke port target (default `554`). Jika root `/` tidak langsung membalas `200`/`401`, otomatis mencoba path umum vendor (`/Streaming/Channels/101`, `/cam/realmonitor?channel=1&subtype=0`, `/live/ch00_0`, `/h264`, `/stream1`, `/onvif1`) serta menampilkan kode status RTSP (`200 OK`, `401 Unauthorized`, `403`, `404`), header `Server`, dan `Public Methods`.
- **Inspeksi Stream & Snapshot (Opsional):** Jika stream merespons (`200`/`401`/`403`), Anda dapat meminta `ffprobe` (`-rtsp_transport tcp`) memeriksa **Codec (H.264/H.265)**, **Resolusi**, **FPS**, dan **Bitrate (kbps)** (rata-rata bitrate otomatis tersimpan untuk dipakai **Modul 20**), sekaligus mengambil **1 frame snapshot `.jpg`** ke `~/cctvtools_reports/`.
- **Ekspor:** CSV / TXT status RTSP per kamera.

### `[7]` Deteksi IP Conflict (ARP Duplicate) `[C]`
- **Fungsi:** Mendeteksi konflik alamat IP (2 perangkat memakai 1 IP yang sama) yang menyebabkan kamera sering putus-nyambung atau gambar tertukar.
- **Kebutuhan:** `ip`, `arping` / `scapy`.
- **Detail Sub-menu & Cara Kerja:**
  - **`[1]` Pindai seluruh subnet lokal / CIDR** atau **`[2]` Uji 1 IP / daftar IP spesifik**.
  - Mengirim beberapa putaran ARP request (via Scapy `AsyncSniffer` + `sendp`, atau fallback `arping -D`) lalu mengumpulkan semua MAC address unik yang merespons per IP. Setiap IP yang dijawab >1 MAC address ditandai sebagai **IP CONFLICT** lengkap dengan OUI vendor masing-masing MAC.
- **Ekspor:** CSV / TXT daftar IP bentrok (atau status aman).

### `[8]` Multi-Ping Monitor (Live Watchdog) `[C]`
- **Fungsi:** Memantau kestabilan koneksi puluhan kamera/NVR secara bersamaan dan terus-menerus di lapangan tanpa membanjiri layar dengan log panjang.
- **Kebutuhan:** `ping`.
- **Cara Kerja:** Menguji ping ke banyak IP target secara paralel (hingga 32 thread per siklus ±1 detik) dalam tampilan tabel live yang menampilkan status **`UP`/`DOWN`**, **Latency terakhir**, statistik **Min / Avg / Max (ms)**, **Packet Loss (%)**, dan **Total Terputus** (*disconnect counter*). Tekan `Ctrl+C` kapan saja untuk berhenti dan melihat ringkasan akhir.
- **Ekspor:** CSV / TXT statistik final `sent/received`, loss, latency, dan total putus.

### `[9]` Cek DHCP Server & Pool `[C]`
- **Fungsi:** Mendeteksi DHCP Server yang aktif di segmen kabel agar teknisi tidak memasang IP statis kamera di dalam jangkauan DHCP.
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Menjalankan `nmap --script broadcast-dhcp-discover` pada interface terpilih. Menampilkan **Server Identifier**, **IP Offered**, **Subnet Mask**, **Router/Gateway**, **DNS Server**, dan **Lease Time**. Memberi peringatan khusus bila terdeteksi **lebih dari 1 DHCP Server** (indikasi rogue router/modem ganda).
- **Ekspor:** CSV / TXT daftar DHCP offer yang ditemukan.

### `[10]` Cek Fisik Kabel (`ethtool` / Error Counter) & Jalur `[C]`
- **Fungsi:** Memisahkan masalah fisik kabel LAN / konektor RJ45 / port switch dari masalah jaringan gateway, NVR, atau internet/cloud P2P.
- **Kebutuhan:** `ethtool`, `ping` | **CLI Cepat:** `cctvtools --cable [IFACE]`.
- **Cara Kerja:**
  - **Diagnostik Fisik (`ethtool` & `ethtool -S`):** Membaca **Link Detected**, **Speed** (`10Mb/s`, `100Mb/s`, `1000Mb/s`), **Duplex** (`Full`/`Half`), **Auto-Negotiation**, serta memeriksa counter error NIC >0 (`err`, `crc`, `drop`, `miss`, `fail`, `collision`, `over`, `abort`, `fifo`). Memberi peringatan jika terjadi `Half Duplex`, kecepatan turun ke `10Mb/s`, atau terdapat CRC/frame error.
  - **Uji Jalur & Cloud P2P:** Ping **Gateway**, **IP NVR Lokal** (opsional), **Internet IP (`8.8.8.8`)**, serta uji resolusi DNS ke **DNS Publik (`google.com`)**, **Cloud P2P Hikvision (`dev.hik-connect.com`)**, dan **Cloud P2P Dahua (`www.easy4ip.com`)**.
- **Ekspor:** CSV / TXT status fisik link dan hasil uji setiap jalur.

### `[11]` Audit Port Tidak Aman (21, 22, 23, 69, 161) `[D]`
- **Fungsi:** Menemukan layanan manajemen lawas atau tidak terenkripsi yang masih terbuka pada perangkat CCTV/jaringan.
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Memindai subnet (`nmap -sS -sU -p T:21,22,23,U:69,161 --open`) untuk port **FTP (`21/tcp`)**, **SSH (`22/tcp`)**, **Telnet (`23/tcp`)**, **TFTP (`69/udp`)**, dan **SNMP (`161/udp`)**. Memberi penilaian **`BERISIKO`** (atau **`PERIKSA`** untuk SSH) beserta rekomendasi hardening spesifik tiap port.
- **Ekspor:** CSV / TXT temuan port berisiko.

### `[12]` Cek Autentikasi RTSP & ONVIF `[D]`
- **Fungsi:** Mengaudit apakah kamera membiarkan stream video RTSP atau layanan kontrol ONVIF diakses tanpa autentikasi password.
- **Cara Kerja:**
  - **ONVIF Audit:** Mengirim request SOAP `GetDeviceInformation`, `GetProfiles`, dan `GetStreamUri` tanpa kredensial; URI RTSP yang berhasil diambil ikut diuji pada langkah RTSP.
  - **RTSP Audit:** Mengirim `RTSP DESCRIBE` ke port `554` untuk root `/` maupun path umum vendor. Jika kamera membalas `200 OK` tanpa auth, status dicatat **`BERISIKO`**; jika menolak dengan `401`/`403`, status dicatat **`AMAN`**.
- **Ekspor:** CSV / TXT penilaian autentikasi per kamera & protokol.

### `[13]` Cek Eksposur UPnP (UDP 1900) `[D]`
- **Fungsi:** Menemukan kamera, NVR, atau router yang masih menyalakan fitur **UPnP** (berpotensi membuka port forwarding otomatis ke internet).
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Menjalankan `nmap -sU -p 1900 --script upnp-info` pada target subnet, lalu merangkum IP, vendor OUI, string `Server`, `Location` URL deskripsi XML, dan daftar layanan UPnP yang diekspos.
- **Ekspor:** CSV / TXT perangkat dengan UPnP aktif.

### `[14]` Audit Enkripsi SSL/TLS (443, 8443) `[D]`
- **Fungsi:** Memeriksa kekuatan enkripsi antarmuka web HTTPS perangkat CCTV/NVR dan mendeteksi protokol/cipher rentan.
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Menjalankan `nmap -p 443,8443 --script ssl-enum-ciphers -T4` pada subnet. Mendeteksi protokol usang (**SSLv3**, **TLSv1.0**, **TLSv1.1**), grade strength terlemah, dan jumlah cipher lemah untuk menandai layanan **`BERISIKO`** vs **`AMAN`** (hanya TLS 1.2/1.3 modern).
- **Ekspor:** CSV / TXT protokol terdukung dan status risiko HTTPS.

### `[15]` Inventaris Versi Service & Firmware `[D]`
- **Fungsi:** Mengumpulkan daftar versi software/server layanan di tiap kamera/NVR sebagai bahan pengecekan pembaruan firmware dan kerentanan (CVE).
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Dapat langsung memakai hasil port/service cache dari Deep Scan terakhir atau memindai ulang port `80,443,554,8000,8080,8443,37777,34567,8899` dengan `nmap -sV --script http-title --version-intensity 5`.
- **Ekspor:** CSV / TXT tabel lengkap IP, vendor, port, service, produk, versi, dan banner/info tambahan.

### `[16]` Cek Segmentasi / Isolasi Jaringan `[D]`
- **Fungsi:** Menguji apakah aturan firewall pemisah antar VLAN (misalnya VLAN Tamu/Kantor terhadap VLAN CCTV) benar-benar memblokir akses.
- **Kebutuhan:** `nmap`.
- **Cara Kerja:** Meminta IP atau CIDR tujuan yang seharusnya terisolasi, lalu melakukan: (1) TCP Connect scan ke port sensitif (`22, 80, 443, 445, 3389` via `nmap -sT -Pn`) dan (2) uji ICMP Ping (`-sn -PE`). Hasil diklasifikasikan menjadi **`TERISOLASI`** (aman), **`ISOLASI PARSIAL (ICMP Tembus)`**, atau **`TEMBUS`** (ada port TCP yang dapat diakses).
- **Ekspor:** CSV / TXT status keterjangkauan tiap port/protokol.

### `[17]` Discovery Vendor (SADP Pro Hikvision & Dahua) `[B]`
- **Fungsi:** Pengganti penuh utilitas **Hikvision SADP** versi desktop di terminal Linux + dukungan **Dahua DHDiscover**, mencakup discovery multi-kanal (termasuk kamera beda subnet / belum aktivasi / tanpa IPv4), inspektor 28-field, aktivasi awal kamera baru, dan konfigurasi IP.
- **Kebutuhan:** Socket UDP/TCP standar Linux; opsional `openssl` (pertukaran kunci RSA/AES SADP multicast saat aktivasi/ubah IP) dan hak akses `root`/`CAP_NET_RAW` untuk kanal raw Layer-2 `0x8033`.
- **CLI Cepat:** `cctvtools --vendor [IFACE]`.
- **Detail Kanal & Sub-menu Konsol SADP Pro:**
  - **`[1]` Scan Multi-Kanal Lengkap:** Mengirim probe serentak ke 4 kanal SADP (`239.255.255.250:37020` `inquiry` & `ResponseMode=2`, `255.255.255.255:37020`, `239.255.255.251:47020` `inquiry_v32`, IPv6 `FF02::C:37020`, serta frame Ethernet raw Layer-2 **`EtherType 0x8033`**) dan **Dahua DHDiscover (`UDP 37810`)**.
  - **`[2]` Cross-Subnet Active Probe (`CProbe`):** Menguji daftar IP atau subnet CIDR lintas-VLAN via port `80/443/8000/8443` dengan endpoint `/SDK/activateStatus` & `/ISAPI/Security/sessionLogin/capabilities`.
  - **`[3]` Inspektor Detail 28 Field:** Menampilkan atribut lengkap perangkat ala `ColumnConfig.xml` (`DeviceType`, `DeviceSN`, `IPv4SubnetMask`, `IPv4Gateway`, `DHCP`, `CommandPort`, `HttpPort`, `HttpsPort`, `SDKOverTLSPort`, IPv6, `DSPVersion`, `BootTime`, `SupportHCPlatform`, `EZVIZBindStatus`, `DeviceLock`).
  - **`[4]` Aktivasi Kamera Hikvision Baru:** Validasi kebijakan password (8–16 karakter, min. 2 kelas karakter), pertukaran kunci RSA+AES (`exchangecode` → `activate`/`activate_v31`) via multicast maupun fallback ISAPI `PUT /ISAPI/System/activate`.
  - **`[5]` Ubah Parameter Jaringan:** Mengubah `IPv4Address`, `Subnet Mask`, `Gateway`, `DHCP`, `CommandPort`, dan `HttpPort` dengan autentikasi password perangkat saat ini via SADP multicast `update` (bekerja meski kamera berada di segmen IP berbeda) atau fallback ISAPI HTTP Digest.
- **Ekspor:** CSV / TXT inventaris lengkap 12 kolom vendor ke `~/cctvtools_reports/`.

### `[18]` Audit Sinkronisasi Jam Kamera (NTP) `[B]`
- **Fungsi:** Menemukan kamera yang jam internalnya melenceng (*time drift*), yang kerap menyebabkan timeline playback rekaman NVR kacau atau sertifikat HTTPS ditolak.
- **Cara Kerja:** Mengambil waktu UTC aktual tiap kamera secara berurutan lewat **ONVIF `GetSystemDateAndTime`**, header **HTTP `Date`**, atau **RTSP `Date`**, lalu membandingkannya dengan jam UTC referensi laptop saat itu. Penilaian status: **`AMAN`** ($\le 30\text{ detik}$), **`GESER`** ($31\text{–}300\text{ detik}$), dan **`MELENCENG`** ($> 300\text{ detik}$).
- **Ekspor:** CSV / TXT selisih waktu kamera dan sumber pembacanya.

### `[19]` Deteksi Broadcast Storm & PoE/VLAN LLDP `[C]`
- **Fungsi:** Mendiagnosis *switching loop* (kabel melingkar/badai broadcast yang melumpuhkan jaringan CCTV) sekaligus memeriksa identitas switch, VLAN port, dan daya PoE secara pasif.
- **Kebutuhan:** `scapy`.
- **Cara Kerja:** Menangkap paket Layer 2 selama 3–20 detik (default 6 detik) dan menghitung laju paket per detik (`pps`): total frame, **Broadcast (`FF:FF:FF:FF:FF:FF`)**, **ARP**, dan **Multicast**:
  - **`NORMAL`** | **`TRAFFIC TINGGI (PERIKSA)`** (Broadcast $\ge 15$ pps atau ARP $\ge 10$ pps) | **`STORM / LOOPING TERDETEKSI`** (Broadcast $\ge 50$ pps atau ARP $\ge 30$ pps).
  - Menampilkan **Top 5 MAC Talkers** pengirim paket terbanyak + vendor OUI serta mendekode TLV **LLDP / LLDP-MED** (Switch, Port ID, **VLAN PVID**, **Daya PoE (Watt)**, IP manajemen switch).
- **Ekspor:** CSV / TXT metrik pps, MAC talker, dan ringkasan LLDP.

### `[20]` Kalkulator Storage HDD & Bandwidth NVR `[E]`
- **Fungsi:** Menghitung estimasi kebutuhan kapasitas harddisk NVR dan beban bandwidth jaringan secara offline saat survei atau perancangan proyek.
- **Cara Kerja:** Input jumlah kamera, pilihan profil bitrate (`2MP H.265` 1536 kbps, `4MP H.265` 2560 kbps, `8MP H.265` 4096 kbps, `2MP H.264` 3072 kbps, `4MP H.264` 5120 kbps, input manual, atau otomatis memakai **rata-rata bitrate hasil `ffprobe` Modul 6**), jam rekam per hari, target retensi hari, dan persentase overhead NVR. Menampilkan total **Bandwidth Masuk NVR (Mbps)**, rekomendasi uplink switch (`100Mbps` vs `Gigabit` pada ambang 45/75 Mbps), konsumsi **GB/hari**, serta total HDD dalam satuan **`TB` (desimal pabrikan)** dan **`TiB` (biner terbaca NVR)**.
- **Ekspor:** CSV / TXT hasil kalkulasi lengkap.

### `[21]` Export Rekap Gabungan Serah Terima (`.md`/`.html`) `[E]`
- **Fungsi:** Menggabungkan seluruh temuan modul yang telah dijalankan dalam satu sesi menjadi 1 dokumen Berita Acara Serah Terima (**BAST**) / laporan audit profesional siap serah terima atau cetak ke PDF.
- **Cara Kerja:** Mengompilasi info topologi perangkat, semua tabel & ringkasan modul yang tercatat di sesi ke file `cctvtools_BAST_<proyek>_<timestamp>.md` dan/atau `.html` di `~/cctvtools_reports/`. Jika Gemini API key aktif, tersedia opsi menambahkan **Ringkasan Eksekutif & Prioritas Perbaikan (AI Gemini)** di bagian awal laporan.

### `[22]` AI Field Advisor & Kelola Gemini API Key `[E]`
- **Fungsi:** Asisten AI berbasis Google Gemini untuk menganalisis hasil scan/audit, menjawab gejala lapangan, dan mengenali banner/firmware perangkat (seluruh modul lain 1–21 & 23–30 tetap 100% jalan offline tanpa fitur ini).
- **Detail Sub-menu:**
  - **`[1]` Analisis Otomatis Hasil Sesi Ini:** Mengirim ringkasan topologi, perangkat, bitrate terukur, dan hasil laporan sesi (tanpa kredensial password) untuk menghasilkan root-cause analysis, urutan perbaikan, dan saran modul lanjutan.
  - **`[2]` Tanya / Konsultasi Gejala Lapangan:** Tanya masalah lapangan secara interaktif, dengan opsi menyertakan konteks scan sesi saat ini.
  - **`[3]` Identifikasi Banner / Firmware Perangkat:** Menganalisis banner HTTP/RTSP, port, dan vendor OUI (dari cache scan terakhir atau tempel manual) untuk mengidentifikasi seri perangkat dan catatan risiko firmware.
  - **`[4]` Kelola Gemini API Key & Model:** Menambah banyak API key sekaligus (dipisah koma, disimpan terenkripsi izin `chmod 600` di `~/.config/cctvtools/gemini.json`), menguji konektivitas seluruh key (termasuk key dari `.env`), menghapus key config CLI, atau mengganti model Gemini. Mendukung **auto-failover multi-key** otomatis saat terjadi error kuota/limit (`HTTP 429` dll).

### `[23]` ONVIF Mass Config (Stream URI, Sync Jam, Reboot) `[B]`
- **Fungsi:** Menjalankan konfigurasi massal ke banyak kamera ONVIF sekaligus dengan autentikasi **WS-Security PasswordDigest** / **HTTP Digest** (kredensial hanya disimpan sementara di memori).
- **Detail Sub-menu:**
  - **`[1]` Dump Main & Sub Stream RTSP URI + Snapshot URI:** Mengambil daftar profil media ONVIF, Main/Sub Stream URI RTSP, dan Snapshot URI tiap kamera dalam satu tabel siap salin/ekspor.
  - **`[2]` Mass Sync Jam Kamera (`SetSystemDateAndTime`):** Menyeragamkan waktu UTC seluruh kamera target mengikuti jam sistem laptop.
  - **`[3]` Remote Reboot Kamera (`SystemReboot`):** Me-reboot banyak kamera sekaligus dari jarak jauh (didahului konfirmasi pengaman).
- **Ekspor:** CSV / TXT hasil ekstraksi URI, status sinkronisasi jam, atau status reboot.

### `[24]` Diagnostik Jalur Lanjutan (MTU, Traceroute, `iperf3`) `[C]`
- **Fungsi:** Mendiagnosis masalah stream RTSP tersendat/putus di jalur lintas VLAN, VPN/tunnel, atau backbone Switch/NVR.
- **Kebutuhan:** `ping`; opsional `traceroute` & `iperf3`.
- **Cara Kerja:**
  - **Path MTU Discovery (PMTUD):** Menguji ukuran MTU maksimum tanpa fragmentasi via binary search `ping -M do` (`548`–`1472` payload + 28 byte header) menuju IP NVR/server/gateway dan memperingatkan jika MTU `< 1500`.
  - **Jejak Hop Rute:** Menampilkan tiap router hop menuju tujuan via `traceroute -n` (maks 15 hop), dengan fallback otomatis `ping -t <ttl>` bila binary `traceroute` belum terpasang.
  - **Uji Throughput TCP (`iperf3`):** Opsional menjalankan tes kecepatan `Send`/`Recv (Mbps)` serta `TCP Retransmits` selama 5 detik (`iperf3 -c ... -t 5 -J`) jika di tujuan sedang aktif `iperf3 -s`.
- **Ekspor:** CSV / TXT nilai Max Path MTU, daftar hop, dan hasil `iperf3`.

### `[25]` Baseline Snapshot & Diff (Before vs After) `[A]`
- **Fungsi:** Mengunci kondisi jaringan "sehat/normal" suatu lokasi proyek ke dalam file JSON, lalu mendeteksi perubahan apa pun saat kunjungan maintenance berikutnya.
- **CLI Cepat:** `cctvtools --compare-baseline SITE` *(keluar dengan exit code **`2`** jika ditemukan selisih, `0` jika identik — siap untuk skrip pemantauan).*
- **Detail Sub-menu & Cara Kerja:**
  - **`[1]` Simpan Baseline Baru:** Membuat snapshot berbasis **Quick Scan**, **Deep CCTV Scan**, atau langsung dari **Cache Sesi** ke `~/.local/share/cctvtools/baselines/<site>.json`.
  - **`[2]` Bandingkan Baseline vs Saat Ini:** Memindai ulang subnet baseline dan melaporkan secara deterministik: perangkat **Hilang**, perangkat **Baru / Asing**, **MAC Berubah** (indikasi ganti unit/spoofing), dan **Port Berubah**.
  - **`[3]` Lihat / Hapus Baseline Tersimpan.**
- **Ekspor:** CSV / TXT rincian selisih sebelum vs sesudah.

### `[26]` Perencana Alokasi IP Otomatis (IP Plan Builder) `[A][E]`
- **Fungsi:** Menyusun tabel pembagian IP statis untuk tim instalasi NVR & kamera tanpa bentrok dengan perangkat eksisting maupun pool DHCP.
- **Cara Kerja:** Mengambil IP yang sudah terpakai (dari cache sesi atau menawarkan Quick Scan langsung di subnet target), lalu meminta pengecualian tambahan (misalnya rentang pool DHCP atau IP server/router, dalam format IP/rentang/CIDR), IP awal alokasi, IP gateway, jumlah NVR, dan jumlah kamera. Menghasilkan daftar terurut (`NVR-01`, `CAM-001`, dst.) lengkap dengan Subnet Mask dan Gateway.
- **Ekspor:** CSV / TXT panduan IP plan tim lapangan.

### `[27]` Identifikasi Perangkat LAN (OUI + mDNS + NetBIOS) `[A]`
- **Fungsi:** Memetakan **semua jenis perangkat** di dalam satu segmen LAN (kamera CCTV, NVR, PC/laptop, HP/Apple, Smart TV, router/switch, printer, IoT) lengkap dengan merek dan nama host-nya.
- **Kebutuhan:** `nmap`, `ip` | **CLI Cepat:** `cctvtools --lan-id [CIDR]`.
- **Cara Kerja (Multi-Sinyal Paralel):**
  - **Host Discovery:** Mendeteksi host aktif (ARP scan lokal atau ICMP+TCP lintas segmen).
  - **OUI Vendor Lookup:** Menggabungkan database internal vendor CCTV & konsumen dengan file OUI sistem Linux (`/usr/share/nmap/nmap-mac-prefixes`, `/usr/share/hwdata/oui.txt`, `/usr/share/ieee-data/oui.txt`, `/usr/share/arp-scan/ieee-oui.txt`).
  - **mDNS Discovery (`UDP 5353`, bit `QU`):** Query layanan `_workstation._tcp.local`, `_airplay._tcp.local`, `_googlecast._tcp.local`, `_companion-link._tcp.local`, `_homekit._tcp.local`, `_http._tcp.local`, `_rtsp._tcp.local`, dan reverse PTR `.local`.
  - **NetBIOS NBSTAT (`UDP 137`):** Mengambil nama komputer Windows/SMB serta Workgroup.
  - **Local Reverse PTR DNS Lookup (Thread-Safe):** Mengecek `/etc/hosts` lalu melakukan query PTR UDP/53 ke nameserver `/etc/resolv.conf`.
  - Mengklasifikasikan setiap host ke kategori (`CCTV / NVR`, `Router / Switch / AP`, `Smart TV / Media`, `Mobile / Apple`, `PC / Workstation`, dll).
- **Ekspor:** CSV / TXT daftar lengkap kategori, IP, MAC, vendor, hostname, dan layanan.

### `[28]` Live LAN Device Watcher `[C]`
- **Fungsi:** Memantau keluar-masuk perangkat baru dan perubahan MAC address pada segmen LAN secara berkala (*real-time*) dalam tabel ringkas tanpa banjir log.
- **Kebutuhan:** `nmap`, `ip` | **CLI Cepat:** `cctvtools --watch-lan [CIDR]`.
- **Cara Kerja:** Melakukan sweep berkala setiap 5–60 detik (default 10 detik), melengkapi hostname via NetBIOS untuk IP yang baru muncul, lalu merekonsiliasi status tiap perangkat menjadi **`BARU`**, **`ONLINE`**, **`OFFLINE`**, atau **`MAC BERUBAH!`** (peringatan bila IP sama tiba-tiba berubah MAC), lengkap dengan waktu pertama terlihat, terakhir terlihat, dan jumlah deteksi. Berhenti dengan `Ctrl+C`.
- **Ekspor:** CSV / TXT status seluruh perangkat selama sesi pemantauan.

### `[29]` ARP Guard / Anti-Spoof Defender `[D]`
- **Fungsi:** Perlindungan & pemantauan **defensif** di mesin lokal terhadap serangan ARP spoofing / rogue gateway di jaringan LAN.
- **Kebutuhan:** `ip`; opsional `scapy`, `arping` | **CLI Cepat:** `cctvtools --arp-guard [IFACE]`.
- **Detail Sub-menu & Cara Kerja:**
  - **`[1]` Pantau Anomali & ARP Spoofing Pasif (Live `Ctrl+C`):** Mengambil baseline tabel ARP neighbor (`ip neigh`) lalu menangkap paket ARP via `scapy` `AsyncSniffer` (fallback otomatis ke polling `ip neigh` setiap 2 detik jika Scapy tak tersedia/dibatasi). Mendeteksi 3 jenis anomali: **`GATEWAY_SPOOF`** (MAC gateway default berubah), **`ARP_FLIP`** (IP non-gateway berpindah MAC), dan **`ARP_REPLY_BURST`** (banjir balasan ARP dalam jendela waktu singkat).
  - **`[2]` Kunci Entri ARP Statis Lokal:** Memasang mapping IP–MAC permanen di tabel ARP laptop lokal (`ip neigh replace <ip> lladdr <mac> dev <iface> nud permanent`) untuk melindungi koneksi laptop ke Gateway atau NVR.
  - **`[3]` Pulihkan Entri ARP Statis ke Mode Dinamis:** Mengembalikan entri ARP yang dikunci pada sesi ini menjadi dinamis kembali (`nud reachable`; juga otomatis ditawarkan saat keluar menu `[0]`).
- **Ekspor:** CSV / TXT riwayat anomali ARP yang tertangkap.

### `[30]` Gateway Lab: Firewall & QoS Lokal (`nftables` / `tc`) `[D]`
- **Fungsi:** Mengatur routing forwarding, pembatasan bandwidth uji, dan isolasi klien **khusus ketika laptop Arch Linux Anda difungsikan sebagai Router / Gateway / Hotspot Lab sementara** (hanya mengontrol trafik yang melewati interface laptop, tanpa teknik ARP spoofing).
- **Kebutuhan:** `ip`, `tc` (`iproute2`); opsional `nftables` (`nft`).
- **Detail Sub-menu & Cara Kerja:**
  - **`[1]` Aktifkan / Nonaktifkan IPv4 Forwarding:** Mengatur `/proc/sys/net/ipv4/ip_forward` (`sysctl`) untuk mengaktifkan fungsi router lab sambil mencatat nilai awalnya agar bisa dikembalikan saat cleanup.
  - **`[2]` Batasi Bandwidth IP Klien Lab (`tc` HTB + SFQ):** Memasang pembatasan rate & ceil `upload/download` (dalam `kbps`, min `8 kbps`) untuk IP kamera/klien uji tertentu pada interface via `tc` HTB + `u32` filter (`default 0` agar trafik IP lain tetap bebas hambatan). Jika IP yang sama diatur ulang, class/rate langsung diperbarui tanpa menduplikasi filter.
  - **`[3]` Isolasi Forwarding IP Klien di Gateway (`nftables`):** Menambahkan rule `drop` untuk `ip saddr` & `ip daddr` target ke dalam tabel terpisah **`inet cctvtools_lab`** (chain `forward`, anti-duplikasi rule) tanpa menyentuh konfigurasi firewall utama sistem Anda.
  - **`[4]` Lihat Aturan Firewall & QoS Aktif:** Menampilkan isi tabel `inet cctvtools_lab` serta `tc class/filter` yang sedang aktif.
  - **`[5]` Reset / Cleanup 1 Klik:** Menghapus bersih tabel `inet cctvtools_lab`, qdisc `tc` pada interface terkait, dan mengembalikan nilai `ip_forward` semula (juga otomatis ditawarkan saat keluar menu `[0]`).

### `[31]` Device Cut (ARP Spoof) + Auto-Restore `[D]`
- **Fungsi:** Memutus akses jaringan sementara satu perangkat (CCTV, HP, PC, NVR) ala **Netcut** lewat ARP spoofing, lengkap dengan scan nmap + identifikasi perangkat agar tidak salah target. Cocok untuk kasus IP conflict / CCTV yang harus dimatikan sementara.
- **Kebutuhan:** root (`sudo`), raw socket `AF_PACKET` (Linux), `nmap`, `ip`, `nmcli` | **CLI Cepat:** `cctvtools --cut [TARGET] [--cut-iface IFACE] [--cut-duration DETIK]`.
- **Detail Alur & Cara Kerja:**
  - **Layar Awal Status Koneksi:** Menampilkan panel **Wi-Fi** (SSID, signal bar + dBm, security, speed, interface, MAC, IP, gateway, subnet) dan **LAN / Ethernet** (link speed, interface, MAC, IP, gateway, subnet), lalu menu `[1] Wi-Fi`, `[2] LAN`, `[r]` refresh, `[q]` keluar.
  - **Scan Perangkat (nmap):** `nmap -sn -T4` (XML) untuk host hidup, dilanjutkan scan port umum (RTSP 554/8554, DVR Dahua 37777, Xiongmai 34567, web, SMB, SSH, RDP, dll) → kolom `#`, `IP`, `MAC`, `Host`, `Vendor`, `Perangkat`, `Port`. Perangkat CCTV tampil sebagai `CCTV/DVR (RTSP)`.
  - **Pilih Target Aman:** ketik nomor, IP, nama/vendor/tipe (`cctv`, `hikvision`, `xiaomi`), atau awalan `cut <target>`; bila cocok lebih dari satu perangkat, kandidat ditampilkan dan diminta lebih spesifik.
  - **Cut & Pulihkan Otomatis:** Mengirim ARP balasan palsu ke target ("gateway ada di MAC laptop") dan ke gateway ("target ada di MAC laptop") tiap detik; `Enter` / `Ctrl+C` / durasi habis / keluar aplikasi memicu pengiriman ARP asli kembali. Target menolak di-cut bila itu gateway atau laptop sendiri.
  - **Cut Non-blocking di GUI:** Aksi `Cut Target` menyalakan poisoning di background; pulihkan dengan aksi `Restore ARP`, isi `Auto-Restore (dtk, 0=manual)`, atau otomatis saat aplikasi ditutup. CLI `--cut TARGET --cut-duration N` memulihkan ARP setelah N detik.
  - **Tindak Lanjut Modul 7:** Setelah Deteksi IP Conflict menemukan duplikat, CLI menawarkan langsung menjalankan Device Cut untuk perangkat yang bentrok.

---

## Instalasi di Arch Linux

### Cara Otomatis (Direkomendasikan)
```bash
git clone https://github.com/TediKun/CCTV-TOOLS.git
cd CCTV-TOOLS
chmod +x install.sh
./install.sh
```
> **Ingin update kode nanti cukup lewat `git pull`?** Jalankan installer dengan mode editable:
> ```bash
> ./install.sh --editable
> ```
> - Dengan **`./install.sh`** (default): kode disalin ke `/opt/cctvtools/venv`; saat ada update GitHub, jalankan `git pull && sudo /opt/cctvtools/venv/bin/pip install --no-deps --force-reinstall .` (atau `./install.sh`).
> - Dengan **`./install.sh --editable`**: `/opt/cctvtools/venv` langsung menunjuk ke folder repo (`src/`), sehingga update kode Python cukup `git pull` (jalankan `./install.sh --editable` lagi hanya bila ada tambahan dependensi baru).

Yang dilakukan oleh [install.sh](install.sh):
- Memeriksa dan menginstal paket sistem Arch wajib (`python`, `nmap`, `iproute2`, `iputils`, `ethtool`, `tcpdump`, `networkmanager`) serta menawarkan paket opsional `ffmpeg` (`ffprobe`/snapshot), `traceroute`, `iperf3`, dan `nftables`.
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
cctvtools --deep 192.168.1.0/24 --export txt
cctvtools --check-ip 192.168.1.50
cctvtools --onvif enp3s0
cctvtools --vendor enp3s0
cctvtools --cable enp3s0
cctvtools --compare-baseline gudang_a
cctvtools --lan-id 192.168.1.0/24
cctvtools --watch-lan 192.168.1.0/24
cctvtools --arp-guard enp3s0
cctvtools --cut                         # alur interaktif status koneksi → scan → cut
cctvtools --cut 192.168.1.20 --cut-duration 30   # cut langsung 30 detik lalu pulihkan
cctvtools --check-deps
cctvtools --version
```
Flag `--cut` tanpa target membuka alur interaktif Modul 31; `--cut <IP/nama/vendor>` langsung cut (opsional `--cut-iface` & `--cut-duration`, 0 = tunggu Enter/Ctrl+C). Flag `--quick`, `--deep`, `--lan-id`, dan `--watch-lan` dapat dipanggil tanpa argumen `CIDR` untuk otomatis memakai subnet lokal aktif; flag `--onvif`, `--vendor`, `--cable`, dan `--arp-guard` juga dapat dipanggil tanpa nama `IFACE` untuk memilih interface aktif secara otomatis. Tambahkan `--export csv` atau `--export txt` untuk langsung mengekspor laporan di mode CLI.

---

## Laporan Ekspor, Baseline & Konfigurasi Gemini

- **Laporan Per-Modul & Rekap BAST (`[21]`):** Disimpan ke direktori user asli Anda (walau dijalankan lewat `sudo`):
  ```text
  ~/cctvtools_reports/
  ```
- **Snapshot Baseline (`[25]`):** Disimpan dalam format JSON per site di:
  ```text
  ~/.local/share/cctvtools/baselines/
  ```
- **Gemini API Key (Opsional, Multi-Key Auto-Failover):** Semua modul `1`–`21` dan `23`–`30` bekerja 100% offline tanpa API key. Untuk mengaktifkan **Modul `[22]`** & ringkasan eksekutif AI di **Modul `[21]`**:
  - **Lewat Menu Tools:** Buka **Menu `[22]` -> `[4]` Kelola Gemini API Key & Model**, masukkan 1 atau beberapa API key (dipisah koma) -> disimpan ke `~/.config/cctvtools/gemini.json` (`chmod 600`).
  - **Lewat `.env` / Environment:** Salin [.env.example](.env.example) ke `~/.config/cctvtools/.env` (atau `./.env`) dan isi `GEMINI_API_KEY` / `GEMINI_API_KEYS=key1,key2,...`.

---

## Pengujian Unit

```bash
python3 -m compileall -q src tests
PYTHONPATH=src python3 -Wd -m unittest discover -s tests -v
```
