import logging
import queue
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple
logger = logging.getLogger(__name__)
FACILITIES = {'KERN': 0, 'USER': 1, 'MAIL': 2, 'DAEMON': 3, 'AUTH': 4, 'SYSLOG': 5, 'LPR': 6, 'NEWS': 7, 'UUCP': 8, 'CRON': 9, 'AUTHPRIV': 10, 'FTP': 11, 'LOCAL0': 16, 'LOCAL1': 17, 'LOCAL2': 18, 'LOCAL3': 19, 'LOCAL4': 20, 'LOCAL5': 21, 'LOCAL6': 22, 'LOCAL7': 23}
SEVERITIES = {'EMERG': 0, 'ALERT': 1, 'CRIT': 2, 'ERR': 3, 'WARNING': 4, 'NOTICE': 5, 'INFO': 6, 'DEBUG': 7}

class SyslogForwarder:

    def __init__(self, persistence=None, enabled: bool=False, host: str='', port: int=514, protocol: str='UDP', facility: str='LOCAL0'):
        self.persistence = persistence
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue(maxsize=2000)
        self._stop_event = threading.Event()
        self.enabled = enabled
        self.host = host.strip()
        self.port = int(port)
        self.protocol = protocol.upper() if protocol.upper() in ('UDP', 'TCP') else 'UDP'
        self.facility = facility.upper() if facility.upper() in FACILITIES else 'LOCAL0'
        if self.persistence:
            self._load_from_db()
        self._worker_thread = threading.Thread(target=self._worker_loop, name='Syslog-Forwarder-Worker', daemon=True)
        self._worker_thread.start()
        logger.info('SyslogForwarder başlatıldı. Durum: %s | Hedef: %s:%d (%s)', 'AKTİF' if self.enabled else 'KAPALI', self.host or 'Tanımsız', self.port, self.protocol)

    def _load_from_db(self) -> None:
        try:
            db_enabled = self.persistence.load_setting('syslog_enabled', '0')
            self.enabled = db_enabled in ('1', 'true', 'True')
            self.host = (self.persistence.load_setting('syslog_host', '') or '').strip()
            self.port = int(self.persistence.load_setting('syslog_port', '514') or 514)
            self.protocol = (self.persistence.load_setting('syslog_proto', 'UDP') or 'UDP').upper()
            self.facility = (self.persistence.load_setting('syslog_facility', 'LOCAL0') or 'LOCAL0').upper()
        except Exception as e:
            logger.error('Syslog ayarları veritabanından yüklenirken hata: %s', e)

    def update_config(self, enabled: bool, host: str, port: int=514, protocol: str='UDP', facility: str='LOCAL0') -> None:
        with self._lock:
            self.enabled = bool(enabled)
            self.host = str(host).strip()
            self.port = int(port)
            self.protocol = protocol.upper() if protocol.upper() in ('UDP', 'TCP') else 'UDP'
            self.facility = facility.upper() if facility.upper() in FACILITIES else 'LOCAL0'
            if self.persistence:
                self.persistence.save_setting('syslog_enabled', '1' if self.enabled else '0')
                self.persistence.save_setting('syslog_host', self.host)
                self.persistence.save_setting('syslog_port', str(self.port))
                self.persistence.save_setting('syslog_proto', self.protocol)
                self.persistence.save_setting('syslog_facility', self.facility)
        logger.info('Syslog yapılandırması güncellendi: Etkin=%s, Hedef=%s:%d (%s, %s)', self.enabled, self.host, self.port, self.protocol, self.facility)

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            return {'enabled': self.enabled, 'host': self.host, 'port': self.port, 'protocol': self.protocol, 'facility': self.facility}

    def forward_radius_event(self, entry: dict) -> None:
        if not self.enabled or not self.host:
            return
        result = entry.get('result', 'UNKNOWN')
        cid = entry.get('calling_station_id', '-')
        nas_ip = entry.get('nas_ip', '-')
        assigned_ip = entry.get('assigned_ip') or '-'
        reason = entry.get('rejection_reason') or '-'
        severity = 'INFO' if result == 'ACCEPT' else 'WARNING'
        msg = f'RADIUS-AUTH result={result} user={cid} nas_ip={nas_ip} assigned_ip={assigned_ip} reason="{reason}"'
        self._enqueue(severity=severity, tag='RADIUS-AUTH', message=msg)

    def forward_audit_event(self, username: str, action: str, details: str, ip_address: str='-', target: str='-') -> None:
        if not self.enabled or not self.host:
            return
        severity = 'NOTICE'
        if 'FAIL' in action or 'REJECT' in action:
            severity = 'WARNING'
        elif 'DELETE' in action or 'REVOKE' in action:
            severity = 'NOTICE'
        msg = f'AUDIT-TRAIL action={action} user={username} client_ip={ip_address} target={target} details="{details}"'
        self._enqueue(severity=severity, tag='RADIUS-AUDIT', message=msg)

    def _enqueue(self, severity: str, tag: str, message: str) -> None:
        try:
            self._queue.put_nowait({'severity': severity, 'tag': tag, 'message': message, 'timestamp': datetime.now(timezone.utc)})
        except queue.Full:
            logger.warning('Syslog iletim kuyruğu dolu! Paket düşürüldü.')

    def _build_syslog_packet(self, item: dict, facility_name: str) -> bytes:
        fac_val = FACILITIES.get(facility_name, 16)
        sev_val = SEVERITIES.get(item.get('severity', 'INFO'), 6)
        pri = fac_val * 8 + sev_val
        ts: datetime = item.get('timestamp', datetime.now(timezone.utc))
        ts_str = ts.strftime('%b %d %H:%M:%S')
        if ts_str[4] == '0':
            ts_str = ts_str[:4] + ' ' + ts_str[5:]
        hostname = socket.gethostname() or 'radius-server'
        tag = item.get('tag', 'RADIUS-AAA')
        message = item.get('message', '')
        packet_str = f'<{pri}>{ts_str} {hostname} {tag}: {message}\n'
        return packet_str.encode('utf-8')

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if not self.enabled or not self.host:
                self._queue.task_done()
                continue
            with self._lock:
                host = self.host
                port = self.port
                proto = self.protocol
                fac = self.facility
            try:
                packet = self._build_syslog_packet(item, fac)
                if proto == 'TCP':
                    self._send_tcp(host, port, packet)
                else:
                    self._send_udp(host, port, packet)
            except Exception as e:
                logger.debug("Syslog paketi '%s:%d' hedefine iletilemedi: %s", host, port, e)
            finally:
                self._queue.task_done()

    def _send_udp(self, host: str, port: int, packet: bytes) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(packet, (host, port))
        finally:
            sock.close()

    def _send_tcp(self, host: str, port: int, packet: bytes) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        try:
            sock.connect((host, port))
            sock.sendall(packet)
        finally:
            sock.close()

    def send_immediate(self, severity: str, tag: str, message: str, host: Optional[str]=None, port: Optional[int]=None, protocol: Optional[str]=None, facility: Optional[str]=None) -> bool:
        h = (host or self.host or '').strip()
        p = int(port or self.port or 514)
        proto = (protocol or self.protocol or 'UDP').upper()
        fac = (facility or self.facility or 'LOCAL0').upper()
        if not h:
            return False
        try:
            item = {'severity': severity, 'tag': tag, 'message': message, 'timestamp': datetime.now(timezone.utc)}
            packet = self._build_syslog_packet(item, fac)
            if proto == 'TCP':
                self._send_tcp(h, p, packet)
            else:
                self._send_udp(h, p, packet)
            logger.info("[SYSLOG ANLIK ILETIM] '%s' logu '%s:%d' (%s) hedefine aninda yollandi.", tag, h, p, proto)
            return True
        except Exception as e:
            logger.warning('Anlik Syslog paketi iletilemedi: %s', e)
            return False

    def test_connection(self, host: str, port: int, protocol: str='UDP', facility: str='LOCAL0') -> Tuple[bool, str]:
        host = host.strip()
        if not host:
            return (False, 'Hedef Syslog sunucu adresi (IP/Hostname) boş olamaz.')
        try:
            test_item = {'severity': 'NOTICE', 'tag': 'RADIUS-TEST', 'message': f"Enterprise RADIUS Syslog Entegrasyon Test Paketi — Başarılı! Zaman: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 'timestamp': datetime.now(timezone.utc)}
            packet = self._build_syslog_packet(test_item, facility)
            if protocol.upper() == 'TCP':
                self._send_tcp(host, port, packet)
            else:
                self._send_udp(host, port, packet)
            return (True, f"Test paketi '{host}:{port}' ({protocol}) hedefine başarıyla iletildi.")
        except Exception as e:
            return (False, f'Test paketi gönderilemedi: {e}')
