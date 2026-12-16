#!/usr/bin/env bash
set -euo pipefail

# Installer resmi CCTV TOOLS (cctvtools) untuk Arch Linux
# Menginstal paket Python ke venv terisolasi (/opt/cctvtools/venv) agar bebas konflik PEP 668
# dan memasang perintah global /usr/local/bin/cctvtools.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="/opt/cctvtools/venv"
BIN_WRAPPER="/usr/local/bin/cctvtools"

PACMAN_PKGS=(
    python
    nmap
    iproute2
    iputils
    ethtool
    tcpdump
    networkmanager
)
OPTIONAL_PKGS=(
    ffmpeg
    traceroute
    iperf3
    nftables
)

echo "========================================="
echo "  Installer CCTV TOOLS untuk Arch Linux  "
echo "========================================="

if ! command -v pacman >/dev/null 2>&1; then
    echo "[!] Peringatan: 'pacman' tidak ditemukan. Pastikan Anda menjalankan di Arch Linux / turunannya."
fi

MISSING_PKGS=()
if command -v pacman >/dev/null 2>&1; then
    for pkg in "${PACMAN_PKGS[@]}"; do
        if ! pacman -Qi "$pkg" >/dev/null 2>&1; then
            MISSING_PKGS+=("$pkg")
        fi
    done
fi

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    echo "[*] Paket sistem wajib berikut belum terpasang: ${MISSING_PKGS[*]}"
    read -r -p "Instal paket tersebut via 'sudo pacman -S --needed' sekarang? [Y/n]: " ans
    ans="${ans:-Y}"
    if [[ "$ans" =~ ^[Yy]$ ]]; then
        sudo pacman -S --needed "${MISSING_PKGS[@]}"
    else
        echo "[!] Anda dapat menginstalnya manual nanti dengan:"
        echo "    sudo pacman -S ${MISSING_PKGS[*]}"
    fi
else
    echo "[+] Semua dependensi wajib Arch Linux sudah terpasang."
fi

if command -v pacman >/dev/null 2>&1; then
    for pkg in "${OPTIONAL_PKGS[@]}"; do
        if ! pacman -Qi "$pkg" >/dev/null 2>&1; then
            echo "[*] Paket opsional '$pkg' belum terpasang (untuk fitur tambahan Modul 6 / Modul 24)."
            read -r -p "Instal paket opsional '$pkg' juga? [y/N]: " opt_ans
            if [[ "${opt_ans:-N}" =~ ^[Yy]$ ]]; then
                sudo pacman -S --needed "$pkg"
            fi
        fi
    done
fi

echo "[*] Menyiapkan virtual environment di $VENV_DIR..."
sudo mkdir -p /opt/cctvtools
sudo python3 -m venv "$VENV_DIR"

echo "[*] Menginstal cctvtools beserta dependensi Python (rich, scapy)..."
sudo "$VENV_DIR/bin/pip" install --upgrade pip
if [[ "${1:-}" == "--editable" ]]; then
    sudo "$VENV_DIR/bin/pip" install --no-build-isolation -e "$SCRIPT_DIR"
else
    sudo "$VENV_DIR/bin/pip" install "$SCRIPT_DIR"
fi

echo "[*] Membuat global command wrapper di $BIN_WRAPPER..."
sudo tee "$BIN_WRAPPER" >/dev/null <<'EOF'
#!/usr/bin/env bash
exec /opt/cctvtools/venv/bin/cctvtools "$@"
EOF
sudo chmod 755 "$BIN_WRAPPER"

echo ""
echo "[+] Instalasi selesai!"
echo "    Jalankan dari direktori mana saja dengan perintah:"
echo "      cctvtools"
echo "    (Skrip akan otomatis meminta autentikasi sudo saat dijalankan)."
