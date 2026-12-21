# 🛡️ Qorix AAA Server & IPAM Portal

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![RFC 2865](https://img.shields.io/badge/RFC-2865%20%2F%202866-green.svg)](https://tools.ietf.org/html/rfc2865)
[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen.svg)]()
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/Qorix-APN-Server?quickstart=1)

[🇬🇧 English](#english) | [🇹🇷 Türkçe](#türkçe)

---

<a name="english"></a>
## 🇬🇧 English

**Qorix** is a high-performance Python-based **RADIUS (Remote Authentication Dial-In User Service) AAA Server** and **IPAM (IP Address Management) Portal** featuring a real-time web management panel, permanent static IP allocation, visual IP pool maps, access whitelisting, audit logging, and RFC 2865 / 2866 compliance.

Designed for enterprise networks, IoT deployments, private cellular APN gateways, and isolated/air-gapped telecom infrastructures (100% offline web assets, zero external CDN dependencies).

### ✨ Features

- **🚀 RFC 2865 / 2866 RADIUS AAA Core:**
  - `Access-Request`, `Access-Accept`, `Access-Reject`, `Access-Challenge` (UDP 1812) and Accounting `Start / Stop / Interim-Update` (UDP 1813).
  - MD5 Request Authenticator verification and response calculation.
  - Pure Python standard library socket/struct packet parser — zero third-party C library dependency.

- **🌐 IPAM (IP Address Management) & Permanent Static IP:**
  - Multi-pool CIDR management (e.g. `10.0.0.0/24`, `172.16.0.0/16`).
  - Interactive visual IP occupancy map (used/free grid with per-IP device owner and description).
  - Automatic collision and duplicate IP prevention.
  - Permanent static IP binding per `Calling-Station-Id` (GSM / Terminal ID) — whether assigned manually or allocated from the first available pool IP, the IP stays permanently bound to the device without expiring.

- **🔒 Whitelist, NAS Control & RBAC:**
  - Strict Whitelist enforcement: only authorized and active terminals can connect, with single or bulk CSV import.
  - NAS IP whitelist management for trusted gateways/routers.
  - Role-Based Access Control (RBAC): `Admin`, `Operator`, `Auditor`, and `Viewer` roles.

- **📊 Modern Air-Gapped Web Management Panel:**
  - Built with Flask, Waitress (multi-threaded WSGI), Bootstrap 5 (Dark & Light Themes), and Chart.js — all assets bundled locally for offline environments.
  - Bilingual UI (`TR` / `EN`) with instant switching and customizable branding.
  - Dashboard with 24-hour traffic chart, Top 10 Most Active Devices, and All-Time Top 10 Least Active Devices (including 0-request inactive devices).
  - Real-time AAA event logs, administrative Audit Trail, and 1-click CSV export.

- **💾 Persistent SQLite Storage & SIEM Integration:**
  - SQLite database in WAL (Write-Ahead Logging) mode with scheduled automatic live backups.
  - Remote RFC 3164 Syslog forwarding (UDP / TCP) for central SIEM platforms (Splunk, QRadar, Wazuh, Graylog, etc.).

### 📋 Requirements

- Linux (Ubuntu 20.04+, Debian 11+, RHEL/Rocky 8+, AlmaLinux) or Windows Server
- Python 3.8+
- SQLite 3

### ⚡ Quick Start (Linux / Ubuntu / Debian)

#### Try Instantly in Browser (GitHub Codespaces)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/Qorix-APN-Server?quickstart=1)

Click the button above to launch a ready-to-use cloud environment. The server starts automatically on port `5000` (Default login: `admin` / `admin123`).

#### 1. Automated Installation
```bash
git clone https://github.com/RuhLets/Qorix-APN-Server.git /opt/radius-server
cd /opt/radius-server
sudo bash install.sh
```

#### 2. Manual Installation
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python main.py --host 0.0.0.0 --port 1812 --acct-port 1813 --web-port 5000 --subnet 10.0.0.0/24
```

### ⚙️ CLI Arguments

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | RADIUS UDP listening interface |
| `--port` | `1812` | RADIUS UDP authentication port |
| `--acct-port` | `1813` | RADIUS UDP accounting port |
| `--secret` | `radius-secret` | RADIUS shared secret |
| `--subnet` | `10.0.0.0/24` | Default initial IPv4 IPAM pool |
| `--web-host` | `0.0.0.0` | Web admin interface binding |
| `--web-port` | `5000` | Web admin HTTP port (e.g. 80 or 5000) |
| `--admin-user` | `admin` | Initial admin username |
| `--admin-pass` | `admin123` | Initial admin password |
| `--db` | `radius.db` | SQLite database file path |

### 🔧 Systemd Service Management

```bash
sudo systemctl status radius-server
sudo systemctl restart radius-server
sudo journalctl -u radius-server -f
```

### 🛡️ Security Best Practices

1. **Change Default Credentials:** Immediately change the `admin` password upon first login.
2. **RADIUS Shared Secret:** Configure a strong shared secret (minimum 16 random characters) via the web panel or CLI.
3. **Firewall:** Allow UDP 1812/1813 only from trusted NAS/GGSN/PGW IP addresses and restrict Web Panel access.

---

<a name="türkçe"></a>
## 🇹🇷 Türkçe

**Qorix**, gerçek zamanlı web yönetim paneline, kalıcı sabit IP tahsisine, görsel IP havuz haritasına, yetkili numara (Whitelist) erişim kontrolüne, denetim izine (Audit Trail) ve RFC 2865 / 2866 uyumluluğuna sahip Python tabanlı bir **RADIUS AAA Sunucusu** ve **IPAM (IP Adresi Yönetimi) Portalıdır**.

Özel hücresel APN ağ geçitleri, IoT saha cihazları ve internete kapalı (offline / air-gapped) ağlar için tasarlanmıştır. Tüm arayüz kütüphaneleri yerel olarak paketlendiği için dış CDN veya internet erişimi gerektirmez.

### ✨ Özellikler

- **🚀 RFC 2865 / 2866 RADIUS AAA Motoru:**
  - Kimlik doğrulama (`Access-Request`, `Access-Accept`, `Access-Reject` — UDP 1812) ve Muhasebe / Oturum Takibi (`Accounting Start / Stop / Interim-Update` — UDP 1813).
  - MD5 Request Authenticator doğrulaması ve yanıt hesaplaması.
  - Harici C kütüphanesi gerektirmeyen saf Python paket işleyici.

- **🌐 IPAM (IP Adresi Yönetimi) & Kalıcı Sabit IP:**
  - Çoklu IPv4 CIDR havuz desteği (örn. `10.0.0.0/24`, `172.16.0.0/16`).
  - Etkileşimli görsel IP doluluk haritası (boş/dolu kutucuklar, üzerine gelince cihaz numarası ve açıklaması).
  - Mükerrer IP ve çakışma engelleme.
  - `Calling-Station-Id` (GSM / Terminal Numarası) bazlı **kalıcı sabit IP**: Yönetici tarafından manuel atanan veya havuzdan ilk boş olarak verilen IP adresi numaraya kalıcı olarak sabitlenir ve zaman aşımına uğramaz.

- **🔒 Yetkili Liste (Whitelist), NAS Kontrolü & Rol Yönetimi (RBAC):**
  - Sıkı Whitelist modu: Yalnızca yetkili ve aktif durumdaki numaralar ağa erişebilir (tekli veya CSV ile toplu ekleme desteği).
  - Yalnızca güvenilir NAS / Router IP adreslerinden istek kabul etme (NAS Whitelist).
  - Rol Bazlı Erişim Kontrolü (RBAC): `Admin`, `Operatör`, `Denetçi (Auditor)` ve `İzleyici (Viewer)` rolleri.

- **📊 Offline / İnternetsiz Çalışan Modern Web Paneli:**
  - Flask, Waitress (çok iş parçacıklı WSGI), Bootstrap 5 (Karanlık / Aydınlık Tema) ve Chart.js — tamamı yerel dosya olarak sunulur.
  - Türkçe / İngilizce (`TR` / `EN`) anlık dil değiştirme ve özelleştirilebilir arayüz başlık/ikon ayarları.
  - Dashboard üzerinde 24 saatlik trafik grafiği, **Son 24 Saat — En Aktif 10 Cihaz** ve **Tüm Zamanlar — En Az İstek Atan 10 Cihaz** (hiç bağlanmamış `0` istekli cihazlar dahil) tabloları.
  - Canlı AAA erişim kayıtları, yönetici denetim izi (Audit Trail) ve tek tıkla `.CSV` dışa aktarma.

- **💾 Kalıcı SQLite Veritabanı & SIEM Entegrasyonu:**
  - WAL (Write-Ahead Logging) modunda SQLite veritabanı ve otomatik zamanlanmış canlı yedekleme.
  - Merkezi SIEM sistemlerine (Splunk, QRadar, Wazuh, Logsign, Graylog vb.) UDP / TCP üzerinden RFC 3164 Syslog aktarımı.

### 📋 Gereksinimler

- Linux (Ubuntu 20.04+, Debian 11+, RHEL/Rocky 8+, AlmaLinux) veya Windows Server
- Python 3.8+
- SQLite 3

### ⚡ Hızlı Kurulum (Linux / Ubuntu / Debian)

#### Tarayıcıda Tek Tıkla Dene (GitHub Codespaces)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/RuhLets/Qorix-APN-Server?quickstart=1)

Yukarıdaki butona tıklayarak kurulum yapmadan tarayıcı üzerinden anında deneyebilirsiniz. Sunucu `5000` portunda otomatik olarak başlar (Varsayılan giriş: `admin` / `admin123`).

#### 1. Otomatik Kurulum
```bash
git clone https://github.com/RuhLets/Qorix-APN-Server.git /opt/radius-server
cd /opt/radius-server
sudo bash install.sh
```

#### 2. Manuel Kurulum
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python main.py --host 0.0.0.0 --port 1812 --acct-port 1813 --web-port 5000 --subnet 10.0.0.0/24
```

### ⚙️ Komut Satırı Parametreleri

| Parametre | Varsayılan | Açıklama |
|---|---|---|
| `--host` | `0.0.0.0` | RADIUS UDP dinleme IP adresi |
| `--port` | `1812` | RADIUS UDP kimlik doğrulama portu |
| `--acct-port` | `1813` | RADIUS UDP muhasebe (accounting) portu |
| `--secret` | `radius-secret` | RADIUS Shared Secret (gizli anahtar) |
| `--subnet` | `10.0.0.0/24` | Başlangıç IPv4 IPAM havuzu |
| `--web-host` | `0.0.0.0` | Web yönetim paneli dinleme adresi |
| `--web-port` | `5000` | Web yönetim paneli HTTP portu (örn. 80 veya 5000) |
| `--admin-user` | `admin` | Başlangıç yönetici kullanıcı adı |
| `--admin-pass` | `admin123` | Başlangıç yönetici şifresi |
| `--db` | `radius.db` | SQLite veritabanı dosya yolu |

### 🔧 Systemd Servis Yönetimi

```bash
# Servis durumunu görüntüle
sudo systemctl status radius-server

# Servisi yeniden başlat
sudo systemctl restart radius-server

# Canlı servis loglarını izle
sudo journalctl -u radius-server -f
```

### 🛡️ Güvenlik Önerileri

1. **Varsayılan Şifreyi Değiştirin:** İlk girişten sonra `admin` şifresini mutlaka değiştirin.
2. **RADIUS Shared Secret:** Web paneli veya CLI üzerinden en az 16 karakterli güçlü bir gizli anahtar belirleyin.
3. **Güvenlik Duvarı:** UDP 1812/1813 portlarını yalnızca yetkili NAS / GGSN / PGW cihazlarına açın ve web paneline erişimi kısıtlayın.
