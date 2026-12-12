import argparse
import ipaddress
import logging
import queue
import socket
import sys
import threading
import time
from typing import Optional
from radius_server import RadiusServer
from radius_packet import CODE_ACCESS_REQUEST, CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT, decode_radius_packet, encode_radius_reply, pretty_print_packet
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s', datefmt='%H:%M:%S', handlers=[logging.StreamHandler(sys.stdout)])
logger = logging.getLogger('Radius.Server')

class RadiusServerThread(threading.Thread):

    def __init__(self, radius: RadiusServer, secret: str='radius-shared-secret-2026', host: str='0.0.0.0', port: int=1812):
        super().__init__(name='RADIUS-UDP', daemon=True)
        self.radius = radius
        self.secret = secret.encode('utf-8')
        self.host = host
        self.port = port
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None

    def set_secret(self, new_secret: str) -> None:
        clean = str(new_secret).strip()
        if not clean:
            raise ValueError('Shared Secret bos olamaz.')
        self.secret = clean.encode('utf-8')
        logger.info('[GUVENLIK] Shared Secret calisma zamaninda guncellendi (Uzunluk: %d).', len(clean))

    def get_secret(self) -> str:
        return self.secret.decode('utf-8', errors='ignore')

    def stop(self):
        self._stop_event.set()
        try:
            dummy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dummy.sendto(b'', (self.host if self.host != '0.0.0.0' else '127.0.0.1', self.port))
            dummy.close()
        except Exception:
            pass

    def run(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, self.port))
            self._sock.settimeout(1.0)
            logger.info('RADIUS sunucu başlatıldı: UDP %s:%d', self.host, self.port)
            logger.info('Shared Secret: %s | Subnet: %s', self.secret.decode(), self.radius.ip_manager.subnet)
        except OSError as e:
            logger.error('Soket açılamadı: %s', e)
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
            threading.Thread(target=self._handle_packet, args=(data, client_addr), daemon=True, name=f'PKT-{client_addr[0]}').start()
        if self._sock:
            self._sock.close()
        logger.info('RADIUS thread durduruldu.')

    def _handle_packet(self, data: bytes, client_addr: tuple):
        client_ip, client_port = client_addr
        packet = decode_radius_packet(data)
        if packet is None:
            logger.warning('[%s] Geçersiz RADIUS paketi. Atlanıyor.', client_ip)
            return
        logger.info('\n[%s:%d] Gelen %s (ID=%d):\n%s', client_ip, client_port, packet['code_name'], packet['identifier'], pretty_print_packet(packet))
        if packet['code'] != CODE_ACCESS_REQUEST:
            logger.warning('[%s] Desteklenmeyen paket kodu: %d. Atlanıyor.', client_ip, packet['code'])
            return
        attrs = packet['attributes']
        nas_ip = attrs.get('NAS-IP-Address') or client_ip
        request_dict = {'Calling-Station-Id': attrs.get('Calling-Station-Id'), 'Calling-Station-ID': attrs.get('Calling-Station-ID'), 'calling_station_id': attrs.get('calling_station_id'), 'NAS-IP-Address': nas_ip, 'client_ip': client_ip, 'client_port': client_port, 'NAS-Port': attrs.get('NAS-Port'), 'User-Name': attrs.get('User-Name')}
        try:
            radius_response = self.radius.handle_access_request(request_dict)
        except Exception as e:
            logger.error('[%s] RadiusServer handler hatası: %s', client_ip, e)
            radius_response = None
        if radius_response and radius_response.is_accepted():
            reply_code = CODE_ACCESS_ACCEPT
            reply_attrs = {k: v for k, v in radius_response.reply_attributes.items() if k not in {'Auth-Type', 'Fall-Through'}}
        else:
            reply_code = CODE_ACCESS_REJECT
            reply_attrs = {}
            if radius_response and radius_response.rejection_reason:
                reply_attrs['Reply-Message'] = radius_response.rejection_reason[:253]
        try:
            reply_packet = encode_radius_reply(code=reply_code, identifier=packet['identifier'], request_authenticator=packet['authenticator'], secret=self.secret, reply_attrs=reply_attrs)
        except Exception as e:
            logger.error('[%s] Yanıt paketi kodlama hatası: %s', client_ip, e)
            return
        self._sock.sendto(reply_packet, client_addr)
        result_name = 'ACCESS-ACCEPT' if reply_code == CODE_ACCESS_ACCEPT else 'ACCESS-REJECT'
        logger.info('[%s:%d] Gönderildi: %s (ID=%d, IP=%s)', client_ip, client_port, result_name, packet['identifier'], radius_response.assigned_ip if radius_response else '-')

class RadiusServiceController:

    def __init__(self, radius: RadiusServer, secret: str='radius-shared-secret-2026', host: str='0.0.0.0', port: int=1812):
        self.radius = radius
        self.secret = secret
        self.host = host
        self.port = port
        self._thread: Optional[RadiusServerThread] = None
        self._is_active = False
        self._lock = threading.Lock()

    def start(self) -> bool:
        with self._lock:
            if self._is_active and self._thread and self._thread.is_alive():
                logger.info('RADIUS servisi zaten aktif çalışıyor.')
                return True
            self._thread = RadiusServerThread(radius=self.radius, secret=self.secret, host=self.host, port=self.port)
            self._thread.start()
            self._is_active = True
            time.sleep(0.3)
            logger.info('RADIUS servisi başlatıldı (UDP %s:%d).', self.host, self.port)
            return True

    def stop(self) -> bool:
        with self._lock:
            if self._thread:
                self._thread.stop()
                self._thread = None
            self._is_active = False
            logger.info('RADIUS servisi durduruldu.')
            return True

    def restart(self) -> bool:
        self.stop()
        time.sleep(0.5)
        return self.start()

    def is_running(self) -> bool:
        return self._is_active and self._thread is not None and self._thread.is_alive()

    def set_secret(self, new_secret: str) -> None:
        self.secret = new_secret
        if self._thread:
            self._thread.set_secret(new_secret)

    def get_secret(self) -> str:
        if self._thread:
            return self._thread.get_secret()
        return self.secret

class AdminCLI(threading.Thread):
    BANNER = '\n+--------------------------------------------------+\n|   PyRadius AAA Server - Admin CLI               |\n|   Komutlar için: help                            |\n+--------------------------------------------------+\n'
    HELP_TEXT = "\nKullanılabilir Komutlar:\n  stats                      Sunucu istatistiklerini göster\n  leases                     Aktif IP kira tablosunu göster\n  profiles                   Tüm attribute profillerini göster\n  revoke <calling_id>        Bir kullanıcının IP kirasını iptal et\n  change-ip <id> [yeni_ip]   Kullanıcının IP'sini değiştir\n  set-global <attr>=<value>  DEFAULT Reply attribute ekle/güncelle\n  set-user <id> <attr>=<v>   Kullanıcıya özel Reply attribute ekle\n  remove-profile <id>        Kullanıcının özel profilini sil\n  quit / exit                Sunucuyu durdur\n"

    def __init__(self, radius: RadiusServer, server_thread: RadiusServerThread):
        super().__init__(name='Admin-CLI', daemon=True)
        self.radius = radius
        self.server = server_thread
        self._running = True

    def stop(self):
        self._running = False

    def run(self):
        print(self.BANNER)
        while self._running:
            try:
                raw = input('RADIUS> ').strip()
            except (EOFError, KeyboardInterrupt):
                print('\nSunucu durduruluyor...')
                self._running = False
                self.server.stop()
                break
            if not raw:
                continue
            parts = raw.split()
            cmd = parts[0].lower()
            try:
                self._dispatch(cmd, parts[1:])
            except Exception as e:
                print(f'[HATA] {e}')

    def _dispatch(self, cmd: str, args: list):
        if cmd in ('quit', 'exit', 'q'):
            print('Sunucu durduruluyor...')
            self._running = False
            self.server.stop()
        elif cmd == 'help':
            print(self.HELP_TEXT)
        elif cmd == 'stats':
            stats = self.radius.get_stats()
            print('\n--- Sunucu İstatistikleri ---')
            for k, v in stats.items():
                print(f'  {k:<25}: {v}')
            print()
        elif cmd == 'leases':
            leases = self.radius.ip_manager.list_leases()
            if not leases:
                print('  (Hiç aktif kira yok)\n')
                return
            print(f'\n--- Aktif IP Kiraları ({len(leases)} adet) ---')
            for cid, ip in leases.items():
                print(f'  {cid:<25} {ip}')
            print()
        elif cmd == 'profiles':
            profiles = self.radius.attr_manager.list_all_profiles()
            print(f'\n--- Attribute Profilleri ({len(profiles)} adet) ---')
            for pid, profile in profiles.items():
                print(f'\n  [{pid}]')
                for category, attrs in profile.items():
                    if attrs:
                        print(f'    {category.upper()}:')
                        for k, v in attrs.items():
                            print(f'      {k:<28} = {v}')
            print()
        elif cmd == 'revoke':
            if not args:
                print('Kullanım: revoke <calling_station_id>')
                return
            cid = args[0]
            ip = self.radius.admin_revoke_ip(cid)
            if ip:
                print(f"OK: '{cid}' için kira iptal edildi. Serbest bırakılan IP: {ip}")
            else:
                print(f"HATA: '{cid}' için aktif kira bulunamadı.")
        elif cmd == 'change-ip':
            if not args:
                print('Kullanım: change-ip <calling_station_id> [yeni_ip]')
                return
            cid = args[0]
            new_ip = args[1] if len(args) > 1 else None
            try:
                result = self.radius.admin_change_ip(cid, new_ip)
                print(f"OK: '{cid}' için yeni IP: {result}")
            except Exception as e:
                print(f'HATA: {e}')
        else:
            print(f"Bilinmeyen komut: '{cmd}'. Yardım için: help")

def _try_int(value: str):
    try:
        return int(value)
    except ValueError:
        return value

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='PyRadius AAA Server', formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=1812)
    parser.add_argument('--secret', default='radius-shared-secret-2026')
    parser.add_argument('--subnet', default='10.0.0.0/24')
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'], default='INFO')
    return parser.parse_args()

def main():
    args = parse_args()
    logging.getLogger().setLevel(getattr(logging, args.log_level))
    radius_core = RadiusServer(subnet=args.subnet)
    radius_thread = RadiusServerThread(radius=radius_core, secret=args.secret, host=args.host, port=args.port)
    radius_thread.start()
    time.sleep(0.3)
    admin_cli = AdminCLI(radius=radius_core, server_thread=radius_thread)
    admin_cli.start()
    try:
        while admin_cli.is_alive() and radius_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('\n[Ctrl+C] Sunucu durduruluyor...')
        radius_thread.stop()
        admin_cli.stop()
    radius_thread.join(timeout=3)
    print('Sunucu kapatıldı.')
if __name__ == '__main__':
    main()
