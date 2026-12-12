"""
RADIUS Accounting Server — UDP 1813
RFC 2866 uyumlu Accounting-Request alıcısı.
Accounting-Start, Stop ve Interim-Update paketlerini işler.
"""

import hashlib
import logging
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger('Radius.Accounting')

# ─── RADIUS Paket Kodları ─────────────────────────────────────
CODE_ACCOUNTING_REQUEST  = 4
CODE_ACCOUNTING_RESPONSE = 5

# ─── Accounting Attribute Tipleri ─────────────────────────────
ACCT_STATUS_TYPE    = 40   # 1=Start, 2=Stop, 3=Interim-Update, 7=Accounting-On, 8=Accounting-Off
ACCT_SESSION_ID     = 44
ACCT_SESSION_TIME   = 46
ACCT_INPUT_OCTETS   = 42   # Gelen bayt (cihazdan ağa)
ACCT_OUTPUT_OCTETS  = 43   # Giden bayt (ağdan cihaza)
ACCT_TERMINATE_CAUSE = 49
CALLING_STATION_ID  = 31
CALLED_STATION_ID   = 30
NAS_IP_ADDRESS      = 4
NAS_PORT            = 5
USER_NAME           = 1
FRAMED_IP_ADDRESS   = 8

# ─── Acct-Status-Type Değerleri ───────────────────────────────
ACCT_STATUS_START          = 1
ACCT_STATUS_STOP           = 2
ACCT_STATUS_INTERIM_UPDATE = 3
ACCT_STATUS_ACCT_ON        = 7
ACCT_STATUS_ACCT_OFF       = 8

# ─── Attribute Adı Eşlemesi ───────────────────────────────────
_ATTR_NAMES: Dict[int, str] = {
    1:  'User-Name',
    4:  'NAS-IP-Address',
    5:  'NAS-Port',
    6:  'Service-Type',
    8:  'Framed-IP-Address',
    30: 'Called-Station-Id',
    31: 'Calling-Station-Id',
    40: 'Acct-Status-Type',
    41: 'Acct-Delay-Time',
    42: 'Acct-Input-Octets',
    43: 'Acct-Output-Octets',
    44: 'Acct-Session-Id',
    45: 'Acct-Authentic',
    46: 'Acct-Session-Time',
    47: 'Acct-Input-Packets',
    48: 'Acct-Output-Packets',
    49: 'Acct-Terminate-Cause',
    61: 'NAS-Port-Type',
    77: 'Connect-Info',
}

_ACCT_STATUS_NAMES: Dict[int, str] = {
    1: 'Start',
    2: 'Stop',
    3: 'Interim-Update',
    7: 'Accounting-On',
    8: 'Accounting-Off',
}


def _decode_attribute_value(attr_type: int, data: bytes) -> Any:
    """Attribute verisini tipine göre çözümler."""
    if attr_type in (4, 8):  # IP Address
        if len(data) == 4:
            return '.'.join(str(b) for b in data)
        return data.hex()
    if attr_type in (5, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 61):  # Integer
        if len(data) == 4:
            return struct.unpack('!I', data)[0]
        return int.from_bytes(data, 'big')
    # String
    try:
        return data.decode('utf-8', errors='replace')
    except Exception:
        return data.hex()


def decode_accounting_packet(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Gelen UDP paketini RADIUS Accounting-Request olarak çözümler.
    Başarısız olursa None döndürür.
    """
    if len(data) < 20:
        return None
    code = data[0]
    identifier = data[1]
    length = struct.unpack('!H', data[2:4])[0]
    authenticator = data[4:20]
    if len(data) < length:
        return None

    attributes: Dict[str, Any] = {}
    raw_attrs: Dict[int, Any] = {}
    pos = 20
    while pos < length:
        if pos + 2 > length:
            break
        attr_type = data[pos]
        attr_len  = data[pos + 1]
        if attr_len < 2 or pos + attr_len > length:
            break
        attr_data = data[pos + 2: pos + attr_len]
        value = _decode_attribute_value(attr_type, attr_data)
        name = _ATTR_NAMES.get(attr_type, f'Attr-{attr_type}')
        attributes[name] = value
        raw_attrs[attr_type] = value
        pos += attr_len

    return {
        'code':           code,
        'identifier':     identifier,
        'length':         length,
        'authenticator':  authenticator,
        'attributes':     attributes,
        'raw_attrs':      raw_attrs,
    }


def encode_accounting_response(identifier: int, request_authenticator: bytes,
                                secret: bytes) -> bytes:
    """
    Accounting-Response (Kod=5) paketi oluşturur.
    RFC 2866'ya göre ResponseAuth = MD5(Code+ID+Length+RequestAuth+Secret)
    """
    length = 20
    length_bytes = struct.pack('!H', length)
    # Authenticator = MD5(Code || Identifier || Length || RequestAuthenticator || Secret)
    pre = bytes([CODE_ACCOUNTING_RESPONSE, identifier]) + length_bytes + request_authenticator + secret
    resp_auth = hashlib.md5(pre).digest()  # noqa: S324
    return bytes([CODE_ACCOUNTING_RESPONSE, identifier]) + length_bytes + resp_auth


class AccountingSessionManager:
    """
    Bellek içi aktif accounting oturum tablosu.
    calling_station_id -> oturum bilgisi
    """

    def __init__(self):
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start_session(self, calling_station_id: str, acct_session_id: str,
                      nas_ip: str, start_time: str) -> None:
        with self._lock:
            self._sessions[calling_station_id] = {
                'acct_session_id':    acct_session_id,
                'calling_station_id': calling_station_id,
                'nas_ip':             nas_ip,
                'start_time':         start_time,
                'bytes_in':           0,
                'bytes_out':          0,
                'last_update':        time.time(),
            }
        logger.info('[ACCT-START] Oturum başlatıldı: %s | NAS: %s | ID: %s',
                    calling_station_id, nas_ip, acct_session_id)

    def update_session(self, calling_station_id: str,
                       bytes_in: int = 0, bytes_out: int = 0) -> None:
        with self._lock:
            sess = self._sessions.get(calling_station_id)
            if sess:
                sess['bytes_in']     = bytes_in
                sess['bytes_out']    = bytes_out
                sess['last_update']  = time.time()

    def stop_session(self, calling_station_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._sessions.pop(calling_station_id, None)

    def get_active_sessions(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return dict(self._sessions)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


class AccountingServer(threading.Thread):
    """
    UDP 1813 portunu dinleyen RADIUS Accounting sunucusu.
    RFC 2866 uyumlu Acct-Start / Stop / Interim-Update işler.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 1813,
                 secret: str = 'radius-shared-secret-2026',
                 persistence=None):
        super().__init__(name='RADIUS-Accounting', daemon=True)
        self.host        = host
        self.port        = port
        self.secret      = secret.encode('utf-8')
        self.persistence = persistence
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self.session_mgr = AccountingSessionManager()

        # İstatistikler
        self._total_requests      = 0
        self._start_events        = 0
        self._stop_events         = 0
        self._interim_events      = 0

    # ── Public API ─────────────────────────────────────────────

    def set_secret(self, new_secret: str) -> None:
        self.secret = new_secret.encode('utf-8')
        logger.info('[ACCT] Shared Secret güncellendi.')

    def stop(self) -> None:
        self._stop_event.set()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b'', ('127.0.0.1', self.port))
            s.close()
        except Exception:
            pass

    def is_running(self) -> bool:
        return self.is_alive() and not self._stop_event.is_set()

    def get_stats(self) -> Dict[str, Any]:
        return {
            'accounting_total':    self._total_requests,
            'accounting_start':    self._start_events,
            'accounting_stop':     self._stop_events,
            'accounting_interim':  self._interim_events,
            'active_sessions':     self.session_mgr.count(),
        }

    # ── Thread Ana Döngü ───────────────────────────────────────

    def run(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
            self._sock.settimeout(1.0)
            logger.info('RADIUS Accounting sunucusu başlatıldı: UDP %s:%d', self.host, self.port)
        except OSError as e:
            logger.error('[ACCT] Soket açılamadı (UDP %d): %s', self.port, e)
            return

        while not self._stop_event.is_set():
            try:
                data, client_addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data or self._stop_event.is_set():
                continue
            threading.Thread(
                target=self._handle_packet,
                args=(data, client_addr),
                daemon=True,
                name=f'ACCT-{client_addr[0]}'
            ).start()

        if self._sock:
            self._sock.close()
        logger.info('[ACCT] Accounting thread durduruldu.')

    # ── Paket İşleme ───────────────────────────────────────────

    def _handle_packet(self, data: bytes, client_addr: tuple) -> None:
        client_ip, client_port = client_addr
        packet = decode_accounting_packet(data)
        if packet is None:
            logger.warning('[ACCT] %s geçersiz paket, atlanıyor.', client_ip)
            return

        if packet['code'] != CODE_ACCOUNTING_REQUEST:
            logger.debug('[ACCT] %s desteklenmeyen kod: %d', client_ip, packet['code'])
            return

        self._total_requests += 1
        attrs = packet['attributes']
        raw   = packet['raw_attrs']

        # Temel alanlar
        calling_id      = attrs.get('Calling-Station-Id') or ''
        acct_session_id = str(attrs.get('Acct-Session-Id', ''))
        nas_ip          = attrs.get('NAS-IP-Address', client_ip) or client_ip
        status_type     = raw.get(ACCT_STATUS_TYPE, 0)
        status_name     = _ACCT_STATUS_NAMES.get(status_type, f'Unknown({status_type})')
        bytes_in        = int(raw.get(ACCT_INPUT_OCTETS,  0) or 0)
        bytes_out       = int(raw.get(ACCT_OUTPUT_OCTETS, 0) or 0)
        session_time    = int(raw.get(ACCT_SESSION_TIME,  0) or 0)
        terminate_cause = str(raw.get(ACCT_TERMINATE_CAUSE, ''))

        logger.info('[ACCT] %s:%d | %s | ID: %s | Status: %s',
                    client_ip, client_port, calling_id, acct_session_id, status_name)

        now_iso = datetime.now(timezone.utc).isoformat()

        if status_type == ACCT_STATUS_START:
            self._start_events += 1
            self.session_mgr.start_session(
                calling_station_id=calling_id,
                acct_session_id=acct_session_id,
                nas_ip=nas_ip,
                start_time=now_iso,
            )
            if self.persistence:
                try:
                    self.persistence.save_accounting_start(
                        calling_station_id=calling_id,
                        acct_session_id=acct_session_id,
                        nas_ip=nas_ip,
                        start_time=now_iso,
                    )
                except Exception as e:
                    logger.debug('[ACCT] DB Start hatası: %s', e)

        elif status_type == ACCT_STATUS_STOP:
            self._stop_events += 1
            sess = self.session_mgr.stop_session(calling_id)
            if self.persistence:
                try:
                    self.persistence.save_accounting_stop(
                        calling_station_id=calling_id,
                        acct_session_id=acct_session_id,
                        stop_time=now_iso,
                        session_duration=session_time,
                        bytes_in=bytes_in,
                        bytes_out=bytes_out,
                        terminate_cause=terminate_cause,
                    )
                except Exception as e:
                    logger.debug('[ACCT] DB Stop hatası: %s', e)
            logger.info('[ACCT-STOP] %s | Süre: %d sn | ↑%s ↓%s byte | Sebep: %s',
                        calling_id, session_time,
                        _fmt_bytes(bytes_in), _fmt_bytes(bytes_out),
                        terminate_cause or '-')

        elif status_type == ACCT_STATUS_INTERIM_UPDATE:
            self._interim_events += 1
            self.session_mgr.update_session(calling_id, bytes_in=bytes_in, bytes_out=bytes_out)
            logger.debug('[ACCT-INTERIM] %s | ↑%s ↓%s byte',
                         calling_id, _fmt_bytes(bytes_in), _fmt_bytes(bytes_out))

        elif status_type in (ACCT_STATUS_ACCT_ON, ACCT_STATUS_ACCT_OFF):
            logger.info('[ACCT] NAS %s: Accounting-%s bildirildi.',
                        nas_ip, 'On' if status_type == ACCT_STATUS_ACCT_ON else 'Off')

        # Accounting-Response gönder
        try:
            reply = encode_accounting_response(
                identifier=packet['identifier'],
                request_authenticator=packet['authenticator'],
                secret=self.secret,
            )
            self._sock.sendto(reply, client_addr)
        except Exception as e:
            logger.error('[ACCT] Yanıt gönderilemedi: %s', e)


def _fmt_bytes(n: int) -> str:
    """Byte sayısını okunabilir formata çevirir."""
    if n < 1024:
        return f'{n}B'
    if n < 1024 ** 2:
        return f'{n/1024:.1f}KB'
    if n < 1024 ** 3:
        return f'{n/1024**2:.1f}MB'
    return f'{n/1024**3:.1f}GB'


class AccountingServiceController:
    """
    Accounting sunucusunu başlatır, durdurur ve yeniden başlatır.
    RadiusServiceController ile aynı arayüz.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 1813,
                 secret: str = 'radius-shared-secret-2026',
                 persistence=None):
        self.host        = host
        self.port        = port
        self.secret      = secret
        self.persistence = persistence
        self._server: Optional[AccountingServer] = None
        self._lock = threading.Lock()

    def start(self) -> bool:
        with self._lock:
            if self._server and self._server.is_running():
                return True
            self._server = AccountingServer(
                host=self.host, port=self.port,
                secret=self.secret, persistence=self.persistence
            )
            self._server.start()
            time.sleep(0.2)
            return True

    def stop(self) -> bool:
        with self._lock:
            if self._server:
                self._server.stop()
                self._server = None
            return True

    def restart(self) -> bool:
        self.stop()
        time.sleep(0.3)
        return self.start()

    def is_running(self) -> bool:
        return self._server is not None and self._server.is_running()

    def set_secret(self, new_secret: str) -> None:
        self.secret = new_secret
        if self._server:
            self._server.set_secret(new_secret)

    def get_stats(self) -> Dict[str, Any]:
        if self._server:
            return self._server.get_stats()
        return {'accounting_total': 0, 'accounting_start': 0,
                'accounting_stop': 0, 'accounting_interim': 0, 'active_sessions': 0}

    def get_session_manager(self) -> Optional[AccountingSessionManager]:
        return self._server.session_mgr if self._server else None
