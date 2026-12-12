# 🛡️ PyRadius AAA Server & IPAM Portal

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![RFC 2865](https://img.shields.io/badge/RFC-2865%20%2F%202866-green.svg)](https://tools.ietf.org/html/rfc2865)
[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen.svg)]()

**PyRadius** is a high-performance, asynchronous Python-based **RADIUS (Remote Authentication Dial-In User Service) AAA Server** featuring a real-time web management panel, built-in dynamic/static IP address management (IPAM), access whitelisting, audit logging, and RFC 2865/2866 compliance.

Designed for enterprise networks, IoT deployments, APN cellular private gateways, and secure telecom/ISP infrastructure.

---

## ✨ Features

- **🚀 RFC 2865 / 2866 RADIUS AAA Core:**
  - `Access-Request`, `Access-Accept`, `Access-Reject`, `Access-Challenge` handling.
  - MD5 Request Authenticator verification and response calculation.
  - Zero third-party C library dependency — pure Python standard library socket/struct packet parser.

- **🌐 Dynamic & Static IP Address Management (IPAM):**
  - CIDR pool allocations (e.g. `10.0.0.0/24`, `172.16.0.0/16`).
  - Automatic collision and duplicate IP allocation prevention.
  - Per-device Static IP binding (by `Calling-Station-Id` / Phone / MAC / Serial).

- **🔒 Whitelist & Security Enforcement:**
  - Whitelist mode: only authorized identifiers can connect.
  - Open Registration mode: dynamic on-the-fly allocation.
  - Role-Based Access Control (RBAC): `Admin`, `Moderator`, `Auditor` roles.

- **📊 Modern Web Management Dashboard:**
  - Built with Flask, Bootstrap 5 (Dark Theme), and Chart.js.
  - Real-time Server-Sent Events (SSE) live traffic stream.
  - Full audit trail logging for all administrative actions.
  - 1-click CSV export for compliance and reporting.

- **💾 Persistent SQLite Storage:**
  - High-performance SQLite database with WAL (Write-Ahead Logging) mode.
  - Automatic scheduled database backups.
  - Persistent historical RADIUS events log.

- **📡 RFC 5424 Remote Syslog Forwarding:**
  - Forward all AAA events to SIEM (Splunk, Elastic, Graylog) over UDP.

---

## 📋 Requirements

- Linux (Ubuntu 20.04+, Debian 11+, RHEL/Rocky 8+, AlmaLinux) or Windows Server
- Python 3.8+
- SQLite 3

---

## ⚡ Quick Start (Linux / Ubuntu / Debian)

### 1. Automated Installation
```bash
git clone https://github.com/RuhLets/APN.git /opt/radius-server
cd /opt/radius-server
sudo bash install.sh
```

### 2. Manual Installation
```bash
# Create virtualenv
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run server
python main.py --host 0.0.0.0 --port 1812 --web-port 80 --subnet 10.0.0.0/24
```

---

## ⚙️ CLI Arguments

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | RADIUS UDP listening interface |
| `--port` | `1812` | RADIUS UDP authentication port |
| `--secret` | `radius-secret` | RADIUS shared secret |
| `--subnet` | `10.0.0.0/24` | Default initial IPv4 IPAM pool |
| `--web-host` | `0.0.0.0` | Web admin interface binding |
| `--web-port` | `5000` | Web admin HTTP port (e.g. 80 or 5000) |
| `--admin-user` | `admin` | Initial admin username |
| `--admin-pass` | `admin123` | Initial admin password |
| `--db` | `radius.db` | SQLite database file path |

---

## 🔧 Systemd Service Management

```bash
# Check service status
sudo systemctl status radius-server

# Restart service
sudo systemctl restart radius-server

# View live journal logs
sudo journalctl -u radius-server -f
```

---

## 🛡️ Security Best Practices

1. **Change Default Credentials:** Immediately change the `admin` password upon first login at `http://your-server-ip/settings`.
2. **RADIUS Shared Secret:** Configure a strong shared secret (minimum 16 random characters) via the web panel or CLI.
3. **Firewall:** Open only UDP 1812 (RADIUS) to authorized NAS/GGSN/PGW IP addresses and restrict Web Panel (TCP 80/443) access.

