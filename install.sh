#!/bin/bash

set -e

echo "======================================================="
echo "  PyRadius AAA Server Kurulumu..."
echo "======================================================="

if [ "$EUID" -ne 0 ]; then
  echo "[-] Lütfen bu betiği root (sudo) yetkisi ile çalıştırın: sudo bash install.sh"
  exit 1
fi

INSTALL_DIR="/opt/radius-server"
APP_USER="radius"
APP_GROUP="radius"

echo "[+] Sistem paketleri güncelleniyor ve bağımlılıklar yükleniyor..."
apt-get update -y
apt-get install -y python3 python3-pip python3-venv sqlite3 ufw

if ! id "$APP_USER" &>/dev/null; then
  echo "[+] Servis kullanıcısı ($APP_USER) oluşturuluyor..."
  useradd --system --no-create-home --shell /bin/false "$APP_USER"
fi

echo "[+] Uygulama dizini ($INSTALL_DIR) hazırlanıyor..."
mkdir -p "$INSTALL_DIR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp -r "$SCRIPT_DIR"/* "$INSTALL_DIR/"

echo "[+] Python Sanal Ortamı (venv) kuruluyor..."
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt"

echo "[+] İzinler yapılandırılıyor..."
chown -R root:root "$INSTALL_DIR"
chmod -R 755 "$INSTALL_DIR"

echo "[+] Systemd servis dosyası kuruluyor..."
cat << 'EOF' > /etc/systemd/system/radius-server.service
[Unit]
Description=PyRadius AAA Server & Web Panel
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
WorkingDirectory=/opt/radius-server
ExecStart=/opt/radius-server/venv/bin/python main.py --host 0.0.0.0 --port 1812 --acct-port 1813 --web-port 80 --db /opt/radius-server/radius.db
Restart=always
RestartSec=3s
LimitNOFILE=65535
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

echo "[+] Servis etkinleştiriliyor ve başlatılıyor..."
systemctl daemon-reload
systemctl enable radius-server
systemctl restart radius-server

echo "[+] Güvenlik duvarı (UFW) portları açılıyor..."
if ufw status | grep -q "Status: active"; then
  ufw allow 1812/udp comment 'RADIUS Authentication UDP'
  ufw allow 1813/udp comment 'RADIUS Accounting UDP'
  ufw allow 80/tcp comment 'RADIUS Web Panel HTTP'
  ufw allow 443/tcp comment 'RADIUS Web Panel HTTPS'
  echo "[+] UFW: Port 1812/udp, 1813/udp, Port 80/tcp ve Port 443/tcp açıldı."
fi

SERVER_IP=$(hostname -I | awk '{print $1}')

echo "======================================================="
echo "  KURULUM BAŞARIYLA TAMAMLANDI! 🎉"
echo "======================================================="
echo "  RADIUS Dinleyici  : UDP $SERVER_IP:1812"
echo "  Web Yönetim Paneli : http://$SERVER_IP"
echo "  Varsayılan Giriş  : admin / admin123"
echo "  Servis Durumu     : systemctl status radius-server"
echo "  Canlı Loglar      : journalctl -u radius-server -f"
echo "======================================================="
