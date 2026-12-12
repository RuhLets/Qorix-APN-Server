import argparse
import hashlib
import logging
import os
import signal
import sys
import threading
import time
from radius_server import RadiusServer
from ip_manager import IPManager
from attribute_manager import AttributeManager
from whitelist_manager import WhitelistManager, MODE_WHITELIST, MODE_OPEN
from request_log import RequestLog
from persistence import PersistenceManager
from server import RadiusServerThread, RadiusServiceController
from web_app import create_app
from syslog_forwarder import SyslogForwarder
from accounting_server import AccountingServiceController
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s', datefmt='%H:%M:%S', stream=sys.stdout)
logger = logging.getLogger('Radius.Main')


def start_backup_scheduler(persistence: PersistenceManager, interval_hours: int = 6):
    def _worker():
        time.sleep(5)
        try:
            persistence.backup_database()
            persistence.checkpoint()
        except Exception as e:
            logger.warning('[YEDEK] Başlangıç veritabanı yedeği alınamadı: %s', e)
        while True:
            try:
                current_hrs = int(persistence.load_setting('backup_interval', str(interval_hours)) or interval_hours)
            except Exception:
                current_hrs = interval_hours
            if current_hrs < 1:
                current_hrs = 1
            time.sleep(current_hrs * 3600)
            try:
                persistence.backup_database()
                persistence.checkpoint()
            except Exception as e:
                logger.warning('[YEDEK] Otomatik periyodik yedekleme hatası: %s', e)
    t = threading.Thread(target=_worker, name='Backup-Scheduler', daemon=True)
    t.start()
    logger.info('Otomatik veritabanı yedekleme servisi aktif (Dinamik periyot kontrolü).')


def run_web_server(flask_app, host: str, port: int, ssl_cert=None, ssl_key=None):
    try:
        import waitress
        logger.info('Multi-Threaded WSGI Sunucusu (Waitress - 32 Worker Thread) başlatılıyor...')
        waitress.serve(flask_app, host=host, port=port, threads=32, connection_limit=200, channel_timeout=15, cleanup_interval=15, _quiet=True)
    except ImportError:
        logger.info('Waitress modülü bulunamadı; standart Flask web motoru kullanılıyor.')
        ssl_ctx = (ssl_cert, ssl_key) if ssl_cert and ssl_key else None
        flask_app.run(host=host, port=port, ssl_context=ssl_ctx, debug=False, threaded=True, use_reloader=False)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Kurumsal RADIUS AAA Sunucusu + Web Yönetim Paneli',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument('--host', default='0.0.0.0', help='RADIUS dinleme adresi')
    parser.add_argument('--port', type=int, default=1812, help='RADIUS Auth UDP portu')
    parser.add_argument('--acct-port', type=int, default=1813, help='RADIUS Accounting UDP portu')
    parser.add_argument('--secret', default='radius-shared-secret-2026', help='RADIUS shared secret')
    parser.add_argument('--subnet', default='10.0.0.0/24', help='IP havuzu subneti')
    parser.add_argument('--web-host', default='0.0.0.0', help='Web panel dinleme adresi')
    parser.add_argument('--web-port', type=int, default=80, help='Web panel portu')
    parser.add_argument('--ssl-cert', default=None, help='HTTPS SSL sertifika dosyası')
    parser.add_argument('--ssl-key', default=None, help='HTTPS SSL anahtar dosyası')
    parser.add_argument('--admin-user', default='admin', help='Varsayılan admin kullanıcı adı')
    parser.add_argument('--admin-pass', default='admin123', help='Varsayılan admin şifresi')
    parser.add_argument('--db', default='radius.db', help='SQLite veritabanı dosya yolu')
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'], default='INFO')
    return parser.parse_args()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def start_lease_cleanup_scheduler(ip_manager, persistence, interval_minutes=5, max_age_hours=24):
    """Tüm IP tahsisleri kalıcı (Sabit IP) olarak kilitlendiği için otomatik kira silme devre dışıdır."""
    logger.info('Kalıcı Sabit IP Politikası aktif: Atanan IP adresleri süresiz olarak numaraya sabitlenir.')


def main():
    args = parse_args()
    logging.getLogger().setLevel(getattr(logging, args.log_level))
    logger.info('=' * 60)
    logger.info('  Kurumsal APN & RADIUS AAA Sunucusu')
    logger.info('=' * 60)

    # ── Veritabanı & Yedekleme ─────────────────────────────────
    persistence = PersistenceManager(db_path=args.db)
    logger.info('Veritabanı: %s (WAL Modu Etkin)', os.path.abspath(args.db))
    start_backup_scheduler(persistence, interval_hours=6)

    # ── Request Log ────────────────────────────────────────────
    request_log = RequestLog(maxlen=5000)
    saved_radius_logs = persistence.load_recent_radius_logs(limit=2000)
    if saved_radius_logs:
        request_log.load_initial(list(reversed(saved_radius_logs)))
        logger.info('Yüklenen geçmiş RADIUS log kaydı: %d adet', len(saved_radius_logs))

    # ── IP Havuzları ───────────────────────────────────────────
    saved_pools = persistence.load_all_pools()
    if not saved_pools:
        persistence.save_pool(args.subnet)
        pools_to_init = [args.subnet]
    else:
        pools_to_init = saved_pools
    ip_mgr = IPManager(subnet=pools_to_init)
    logger.info('Yüklenen IP havuzları: %s', ', '.join(pools_to_init))

    # ── Kiralar ───────────────────────────────────────────────
    saved_leases = persistence.load_all_leases()
    for cid, ip in saved_leases.items():
        try:
            ip_mgr._leases[cid] = ip
            ip_mgr._used_ips.add(ip)
        except Exception as e:
            logger.warning('Kira yüklenemedi %s->%s: %s', cid, ip, e)
    logger.info('Yüklenen kira: %d adet', len(saved_leases))

    # ── Attribute Profilleri ───────────────────────────────────
    attr_mgr = AttributeManager()
    saved_default = persistence.load_default_profile()
    if saved_default.get('reply'):
        attr_mgr.set_default_reply(saved_default['reply'])
    if saved_default.get('check'):
        attr_mgr.set_default_check(saved_default['check'])
    saved_user_profiles = persistence.load_all_user_profiles()
    for cid, profile in saved_user_profiles.items():
        if profile.get('reply'):
            attr_mgr.set_user_reply(cid, profile['reply'])
            prof_ip = profile['reply'].get('Framed-IP-Address')
            if prof_ip and prof_ip != '255.255.255.254' and ip_mgr.is_ip_in_pools(prof_ip):
                try:
                    ip_mgr.assign_static_ip(cid, prof_ip)
                    persistence.save_lease(cid, prof_ip)
                except Exception as e:
                    logger.warning('Profil sabit IP senkronizasyon uyarısı (%s -> %s): %s', cid, prof_ip, e)
        if profile.get('check'):
            attr_mgr.set_user_check(cid, profile['check'])
    logger.info('Yüklenen kullanıcı profili: %d adet', len(saved_user_profiles))

    # ── Whitelist & Kalıcı Sabit IP Senkronizasyonu ────────────
    saved_auth_mode = persistence.load_setting('auth_mode', MODE_WHITELIST)
    whitelist_mgr = WhitelistManager(default_mode=saved_auth_mode)
    saved_numbers = persistence.load_all_authorized_numbers()
    for item in saved_numbers:
        cid = item['calling_station_id']
        whitelist_mgr.add_number(
            calling_station_id=cid,
            description=item.get('description', ''),
            is_active=item.get('is_active', True),
            created_at=item.get('created_at')
        )
        # Henüz sabit IP atanmamış yetkili numaralara sıradaki ilk boş IP'yi kalıcı olarak ata
        if not ip_mgr.get_ip(cid):
            try:
                auto_static_ip = ip_mgr.assign_ip(cid)
                persistence.save_lease(cid, auto_static_ip)
                logger.info('[SABİT IP KİLİTLENDİ] Yetkili numara %s -> %s kalıcı olarak atandı.', cid, auto_static_ip)
            except Exception as e:
                logger.warning('Yetkili numara için otomatik sabit IP atanamadı (%s): %s', cid, e)
    logger.info('Yüklenen yetkili numara: %d adet (Aktif: %d) | Güvenlik Modu: %s',
                whitelist_mgr.count(), whitelist_mgr.active_count(), whitelist_mgr.mode)

    # ── RADIUS Core ────────────────────────────────────────────
    syslog_forwarder = SyslogForwarder(persistence=persistence)
    radius = RadiusServer(
        ip_manager=ip_mgr, attr_manager=attr_mgr,
        whitelist_manager=whitelist_mgr, request_log=request_log,
        syslog_forwarder=syslog_forwarder, persistence=persistence
    )

    # ── Shared Secret ──────────────────────────────────────────
    saved_secret = persistence.load_setting('shared_secret')
    if not saved_secret:
        saved_secret = args.secret
        persistence.save_setting('shared_secret', saved_secret)
    logger.info('Shared Secret yüklendi (Uzunluk: %d karakter)', len(saved_secret))

    # ── RADIUS Authentication Sunucusu (UDP 1812) ──────────────
    radius_controller = RadiusServiceController(radius=radius, secret=saved_secret, host=args.host, port=args.port)
    radius_controller.start()

    # ── RADIUS Accounting Sunucusu (UDP 1813) ─────────────────
    acct_port = getattr(args, 'acct_port', 1813)
    accounting_controller = AccountingServiceController(
        host=args.host, port=acct_port,
        secret=saved_secret, persistence=persistence
    )
    accounting_controller.start()
    logger.info('RADIUS Accounting Sunucusu başlatıldı (UDP %s:%d).', args.host, acct_port)

    # ── Lease Temizlik Servisi ─────────────────────────────────
    start_lease_cleanup_scheduler(ip_mgr, persistence)

    # ── Kullanıcılar & Web Paneli ──────────────────────────────
    saved_users = persistence.load_all_users()
    if not saved_users:
        default_admin_hash = hash_password(args.admin_pass)
        persistence.save_user(username=args.admin_user, password_hash=default_admin_hash,
                              role='admin', full_name='Sistem Yöneticisi')
        saved_users = persistence.load_all_users()
    admin_users = {u['username']: u['password_hash'] for u in saved_users}
    logger.info('Yüklenen kullanıcı: %d adet', len(saved_users))

    web_config = {
        'users': admin_users,
        'secret_key': os.environ.get('RADIUS_SECRET_KEY', 'radius-flask-secret-key'),
        'secret': saved_secret,
        'host': args.host,
        'port': args.port,
        'acct_port': acct_port,
        'web_port': args.web_port,
        'subnet': args.subnet,
        'secret_len': len(saved_secret)
    }
    flask_app = create_app(
        radius=radius, request_log=request_log, persistence=persistence,
        config=web_config, server_controller=radius_controller,
        syslog_forwarder=syslog_forwarder, accounting_controller=accounting_controller
    )
    web_thread = threading.Thread(
        target=lambda: run_web_server(flask_app=flask_app, host=args.web_host,
                                       port=args.web_port, ssl_cert=args.ssl_cert, ssl_key=args.ssl_key),
        name='Flask-WSGI', daemon=True
    )
    web_thread.start()
    time.sleep(0.5)

    proto = 'https' if args.ssl_cert and args.ssl_key else 'http'
    host_display = 'localhost' if args.web_host == '0.0.0.0' else args.web_host
    if (proto == 'http' and args.web_port == 80) or (proto == 'https' and args.web_port == 443):
        url_display = f'{proto}://{host_display}'
    else:
        url_display = f'{proto}://{host_display}:{args.web_port}'
    logger.info('=' * 60)
    logger.info('  RADIUS Auth  : %s:%d (UDP)', args.host, args.port)
    logger.info('  RADIUS Acct  : %s:%d (UDP)', args.host, acct_port)
    logger.info('  Web Panel    : %s', url_display)
    logger.info('  Admin Giriş  : %s / %s', args.admin_user, args.admin_pass)
    logger.info('  Subnet       : %s', args.subnet)
    logger.info('  Veritabanı   : %s', args.db)
    logger.info('=' * 60)
    logger.info("Durdurmak için Ctrl+C'ye basın.")

    stop_event = threading.Event()

    def _handle_shutdown_signal(sig, frame):
        sig_name = signal.Signals(sig).name if hasattr(signal, 'Signals') else str(sig)
        logger.info('\n[SİNYAL] Kapatma sinyali alındı (%s). Güvenli kapanış başlatılıyor...', sig_name)
        stop_event.set()
    signal.signal(signal.SIGINT, _handle_shutdown_signal)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, _handle_shutdown_signal)
    try:
        while not stop_event.is_set() and web_thread.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info('\n[SİNYAL] Klavye kesmesi (Ctrl+C) algılandı.')
    logger.info('[KAPANIŞ] RADIUS dinleyicisi durduruluyor...')
    radius_controller.stop()
    accounting_controller.stop()
    logger.info('[KAPANIŞ] Veritabanı WAL checkpoint yapılıyor...')
    try:
        persistence.checkpoint()
    except Exception as e:
        logger.debug('Checkpoint hatası: %s', e)
    logger.info('Kurumsal APN & RADIUS AAA Sunucusu başarıyla kapatıldı.')


if __name__ == '__main__':
    main()
