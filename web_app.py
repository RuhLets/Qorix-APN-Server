import functools
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from flask import Flask, Response, jsonify, redirect, render_template, request, send_file, session, stream_with_context, url_for
logger = logging.getLogger('Radius.Web')
ROLE_ADMIN = 'admin'
ROLE_MODERATOR = 'moderator'
ROLE_AUDITOR = 'auditor'

def validate_calling_station_id(cid: str) -> str:
    clean = str(cid).strip()
    if not clean:
        raise ValueError('Calling-Station-ID (Telefon Numarası) boş olamaz.')
    if '..' in clean:
        raise ValueError(f"Geçersiz numara biçimi '{clean}'. Çift nokta (..) içeremez.")
    if not re.match('^[0-9a-zA-Z\\-_:.]+$', clean):
        raise ValueError(f"Geçersiz karakterler içeren numara: '{clean}'. Yalnızca rakam kullanılabilir.")
    digits_only = re.sub('\\D', '', clean)
    if len(digits_only) != 12:
        raise ValueError(f"Hatalı GSM/Hat Numarası '{clean}' ({len(digits_only)} hane). Numara tam olarak 12 rakam olmalıdır (Örnek: 905321234567).")
    return clean

def validate_ipv4_address(ip_str: str) -> str:
    clean = str(ip_str).strip()
    if not clean:
        return ''
    try:
        ip_obj = ipaddress.IPv4Address(clean)
        return str(ip_obj)
    except Exception:
        raise ValueError(f"Geçersiz IP adresi '{clean}'. IPv4 oktetleri 0-255 arasında olmalıdır (Örnek: 192.168.248.50).")

def format_duration(seconds: float) -> str:
    s = int(seconds)
    days, s = divmod(s, 86400)
    hours, s = divmod(s, 3600)
    mins, s = divmod(s, 60)
    parts = []
    if days > 0:
        parts.append(f'{days} gün')
    if hours > 0 or days > 0:
        parts.append(f'{hours} saat')
    parts.append(f'{mins} dk')
    parts.append(f'{s} sn')
    return ' '.join(parts)

def create_app(radius, request_log, persistence, config: dict, server_thread=None, server_controller=None, syslog_forwarder=None, accounting_controller=None) -> Flask:
    app = Flask(__name__)
    app.config['TEMPLATES_AUTO_RELOAD'] = True
    app.jinja_env.auto_reload = True
    app.start_time = time.time()
    app.secret_key = config.get('secret_key', 'radius-server-default-secret-2026')
    ctrl = server_controller or server_thread
    app.radius_controller = ctrl
    app.radius_server_thread = ctrl
    app.syslog_forwarder = syslog_forwarder
    app.accounting_controller = accounting_controller

    # ── Brute-Force Koruması ─────────────────────────────────
    import threading as _threading
    _login_attempts: Dict[str, List[float]] = {}
    _locked_ips: Dict[str, float] = {}
    _BRUTE_MAX_ATTEMPTS = 5
    _BRUTE_WINDOW_SEC   = 300
    _BRUTE_LOCKOUT_SEC  = 900
    _brute_lock = _threading.Lock()

    def _is_ip_locked(ip: str) -> bool:
        with _brute_lock:
            unlock_at = _locked_ips.get(ip)
            if unlock_at and time.time() < unlock_at:
                return True
            if unlock_at:
                del _locked_ips[ip]
            return False

    def _record_failed_login(ip: str) -> bool:
        with _brute_lock:
            now = time.time()
            attempts = [t for t in _login_attempts.get(ip, []) if now - t < _BRUTE_WINDOW_SEC]
            attempts.append(now)
            _login_attempts[ip] = attempts
            if len(attempts) >= _BRUTE_MAX_ATTEMPTS:
                _locked_ips[ip] = now + _BRUTE_LOCKOUT_SEC
                _login_attempts[ip] = []
                return True
            return False

    def _clear_failed_logins(ip: str) -> None:
        with _brute_lock:
            _login_attempts.pop(ip, None)
            _locked_ips.pop(ip, None)

    if syslog_forwarder:
        _orig_log_audit = persistence.log_audit

        def _logged_audit(username, action, details='', ip_address='-', target='-', status='SUCCESS'):
            res = _orig_log_audit(username, action, details=details, ip_address=ip_address, target=target, status=status)
            try:
                syslog_forwarder.forward_audit_event(username, action, details, ip_address=ip_address, target=target)
            except Exception as e:
                logger.debug('Syslog audit iletim hatası: %s', e)
            return res
        persistence.log_audit = _logged_audit

    def login_required(f):

        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated_function

    def admin_required(f):

        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            role = str(session.get('role', 'operator')).strip().lower()
            if role != ROLE_ADMIN:
                if request.path.startswith('/api/'):
                    return (jsonify({'ok': False, 'message': 'Erişim Engellendi: Bu işlem için Yönetici (Admin) yetkisi gereklidir.'}), 403)
                return (render_template('403.html', title='Yönetici Yetkisi Gerekli', message='Bu sayfadaki yapılandırmalara yalnızca Sistem Yöneticisi (Admin) erişebilir.'), 403)
            return f(*args, **kwargs)
        return decorated_function

    def operator_required(f):

        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            role = str(session.get('role', 'operator')).strip().lower()
            if role not in (ROLE_ADMIN, 'operator', 'moderator'):
                if request.path.startswith('/api/'):
                    return (jsonify({'ok': False, 'message': 'Erişim Engellendi: Bu işlem için Operatör veya Yönetici yetkisi gereklidir. Denetçi hesabı salt-okunurdur.'}), 403)
                return (render_template('403.html', title='Operatör Yetkisi Gerekli', message='Bu işlem için Operatör veya Yönetici yetkisi gereklidir.'), 403)
            return f(*args, **kwargs)
        return decorated_function

    def get_client_ip() -> str:
        if request.headers.get('X-Forwarded-For'):
            return request.headers.get('X-Forwarded-For').split(',')[0].strip()
        if request.headers.get('X-Real-IP'):
            return request.headers.get('X-Real-IP').strip()
        return request.remote_addr or '127.0.0.1'

    def _get_descriptions_map() -> Dict[str, str]:
        desc_map: Dict[str, str] = {}
        try:
            for n in radius.admin_list_authorized_numbers():
                cid = str(n.get('calling_station_id', '')).strip()
                if cid:
                    desc_map[cid] = n.get('description', '') or ''
        except Exception:
            pass
        return desc_map

    @app.before_request
    def check_session_timeout():
        if request.endpoint in ('login', 'login_post', 'static', 'api_health', 'healthz') or request.path.startswith('/static'):
            return
        if 'user' in session:
            now = time.time()
            last_active = session.get('last_activity', now)
            if now - last_active > 1800:
                u = session.get('user', 'bilinmeyen')
                persistence.log_audit(u, 'AUTH_TIMEOUT', 'Hareketsizlik nedeniyle 30 dakika sonra oturum otomatik olarak kapatıldı.', ip_address=get_client_ip())
                session.clear()
                if request.path.startswith('/api/'):
                    return (jsonify({'ok': False, 'timeout': True, 'message': 'Oturum süreniz doldu. Lütfen tekrar giriş yapın.'}), 401)
                return redirect(url_for('login', timeout='1'))
            session['last_activity'] = now

    @app.context_processor
    def inject_user():
        ctrl_obj = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
        is_running = ctrl_obj.is_running() if ctrl_obj and hasattr(ctrl_obj, 'is_running') else True
        role = str(session.get('role', 'operator')).strip().lower()
        branding = persistence.get_branding() if hasattr(persistence, 'get_branding') else {}
        return {
            'current_user': session.get('user'),
            'current_role': role,
            'is_admin': role == ROLE_ADMIN,
            'is_moderator': role in ('operator', 'moderator'),
            'is_operator': role in (ROLE_ADMIN, 'operator', 'moderator'),
            'is_auditor': role in (ROLE_AUDITOR, 'viewer'),
            'is_service_running': is_running,
            'branding': branding
        }

    @app.route('/login', methods=['GET'])
    def login():
        if 'user' in session:
            return redirect(url_for('dashboard'))
        timeout_msg = None
        if request.args.get('timeout') == '1':
            timeout_msg = 'Güvenlik nedeniyle 30 dakika hareketsiz kaldığınız için oturumunuz otomatik olarak kapatıldı.'
        return render_template('login.html', timeout_msg=timeout_msg)

    @app.route('/login', methods=['POST'])
    def login_post():
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        ip = get_client_ip()

        # ── Brute-Force IP Kilit Kontrolü ───────────────────
        if _is_ip_locked(ip):
            remaining = int((_locked_ips.get(ip, 0) - time.time()) / 60) + 1
            persistence.log_audit(username or '-', 'AUTH_BLOCKED',
                f'IP adresi kilitli — brute-force koruması aktif ({remaining} dk kaldı).',
                ip_address=ip, status='BLOCKED')
            return render_template('login.html',
                error=f'Çok fazla başarısız giriş denemesi. IP adresiniz {remaining} dakika boyunca kilitlendi.')

        if not username or not password:
            return render_template('login.html', error='Kullanıcı adı ve şifre zorunludur.')
        password_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
        db_user = persistence.get_user(username)
        if db_user:
            if db_user['password_hash'] == password_hash:
                _clear_failed_logins(ip)
                session['user'] = username
                session['role'] = db_user.get('role', ROLE_MODERATOR)
                session['full_name'] = db_user.get('full_name', '')
                logger.info('[GİRİŞ] Kullanıcı: %s | Rol: %s', username, session['role'])
                persistence.log_audit(username, 'AUTH_LOGIN', 'Web paneline başarıyla giriş yapıldı.', ip_address=ip)
                return redirect(url_for('dashboard'))
            locked = _record_failed_login(ip)
            persistence.log_audit(username, 'AUTH_LOGIN_FAILED', 'Hatalı şifre ile başarısız giriş denemesi.', ip_address=ip, status='FAILED')
            if locked:
                persistence.log_audit(username, 'AUTH_BLOCKED', f'IP {ip} brute-force nedeniyle 15 dakika kilitlendi.', ip_address=ip, status='BLOCKED')
                return render_template('login.html', error='Çok fazla hatalı deneme! IP adresiniz 15 dakika boyunca kilitlendi.')
            return render_template('login.html', error='Geçersiz kullanıcı adı veya şifre.')
        users = config.get('users', {})
        if username in users:
            if users[username] == password_hash:
                _clear_failed_logins(ip)
                session['user'] = username
                session['role'] = ROLE_ADMIN
                session['full_name'] = 'Sistem Yöneticisi'
                persistence.save_user(username, password_hash, role=ROLE_ADMIN, full_name='Sistem Yöneticisi')
                logger.info('[GİRİŞ] Varsayılan Admin: %s', username)
                persistence.log_audit(username, 'AUTH_LOGIN', 'Varsayılan Admin ile web paneline giriş yapıldı.', ip_address=ip)
                return redirect(url_for('dashboard'))
            locked = _record_failed_login(ip)
            persistence.log_audit(username, 'AUTH_LOGIN_FAILED', 'Hatalı şifre ile başarısız giriş denemesi.', ip_address=ip, status='FAILED')
            if locked:
                return render_template('login.html', error='Çok fazla hatalı deneme! IP adresiniz 15 dakika boyunca kilitlendi.')
            return render_template('login.html', error='Geçersiz kullanıcı adı veya şifre.')
        _record_failed_login(ip)
        persistence.log_audit(username, 'AUTH_LOGIN_FAILED', 'Tanımsız kullanıcı adı ile başarısız giriş denemesi.', ip_address=ip, status='FAILED')
        return render_template('login.html', error='Geçersiz kullanıcı adı veya şifre.')

    @app.route('/logout')
    def logout():
        u = session.get('user', 'bilinmeyen')
        persistence.log_audit(u, 'AUTH_LOGOUT', 'Web panel oturumu kapatıldı.', ip_address=request.remote_addr)
        session.clear()
        return redirect(url_for('login'))

    @app.route('/')
    @login_required
    def dashboard():
        stats = radius.get_stats()
        return render_template('dashboard.html', stats=stats)

    @app.route('/leases')
    @operator_required
    def leases():
        return render_template('leases.html')

    @app.route('/pools')
    @operator_required
    def pools():
        return render_template('pools.html')

    @app.route('/whitelist')
    @operator_required
    def whitelist():
        return render_template('whitelist.html')

    @app.route('/profiles')
    @operator_required
    def profiles():
        return render_template('profiles.html')

    @app.route('/logs')
    @login_required
    def logs():
        return render_template('logs.html')

    @app.route('/audit')
    @login_required
    def audit():
        initial_logs = persistence.list_audit_logs(limit=500) if persistence else []
        desc_map = _get_descriptions_map()
        for row in initial_logs:
            t = str(row.get('target', '')).strip()
            row['target_description'] = desc_map.get(t, '')
        return render_template('audit.html', initial_logs=initial_logs)

    @app.route('/settings')
    @admin_required
    def settings():
        current_secret = ''
        ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
        if ctrl and hasattr(ctrl, 'get_secret'):
            current_secret = ctrl.get_secret()
        elif config.get('secret'):
            current_secret = config.get('secret')
        else:
            current_secret = persistence.load_setting('shared_secret', 'radius-shared-secret-2026')
        backups = persistence.list_backups()
        uptime_sec = time.time() - getattr(app, 'start_time', time.time())
        pools = radius.admin_list_pools() if hasattr(radius, 'admin_list_pools') else [{'subnet': str(radius.ip_manager.subnet), 'total_ips': radius.ip_manager.total_count(), 'available_ips': radius.ip_manager.available_count()}]
        ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
        is_running = ctrl.is_running() if ctrl and hasattr(ctrl, 'is_running') else True
        primary_subnet = str(getattr(radius.ip_manager, 'subnet', config.get('subnet', '10.0.0.0/24')))
        safe_config = {
            'server_name': persistence.load_setting('server_name', 'PYRADIUS-SERVER-01'),
            'primary_subnet': primary_subnet,
            'subnet': primary_subnet,
            'pools': pools,
            'host': config.get('host', '0.0.0.0'),
            'listen_ip': config.get('host', '0.0.0.0'),
            'auth_port': config.get('port', 1812),
            'acct_port': config.get('acct_port', 1813),
            'web_port': config.get('web_port', 5000),
            'port': config.get('port', 1812),
            'secret_len': len(current_secret),
            'current_secret': current_secret,
            'lease_time': int(persistence.load_setting('lease_time', '86400') or 86400),
            'backup_interval': int(persistence.load_setting('backup_interval', '6') or 6),
            'is_service_running': is_running,
            'uptime_text': format_duration(uptime_sec),
            'backups': backups,
            'backup_count': len(backups)
        }
        return render_template('settings.html', config=safe_config)

    @app.route('/users')
    @admin_required
    def users():
        db_users = persistence.load_all_users()
        if not db_users:
            db_users = [{'username': u, 'role': ROLE_ADMIN, 'full_name': 'Admin'} for u in config.get('users', {})]
        safe_config = {'users': db_users}
        return render_template('users.html', config=safe_config)

    @app.route('/integrations')
    @admin_required
    def integrations():
        sf = getattr(app, 'syslog_forwarder', None)
        syslog_cfg = sf.get_config() if sf else {
            'enabled': persistence.load_setting('syslog_enabled', '0') in ('1', 'true', 'True'),
            'host': persistence.load_setting('syslog_host', '127.0.0.1'),
            'port': int(persistence.load_setting('syslog_port', '514') or 514),
            'protocol': persistence.load_setting('syslog_proto', 'UDP') or 'UDP',
            'facility': persistence.load_setting('syslog_facility', 'LOCAL0') or 'LOCAL0'
        }
        safe_config = {'syslog': syslog_cfg}
        return render_template('integrations.html', config=safe_config, syslog=syslog_cfg)

    @app.route('/branding')
    @admin_required
    def branding_page():
        branding = persistence.get_branding() if hasattr(persistence, 'get_branding') else {}
        return render_template('branding.html', branding=branding)

    @app.route('/nas')
    @operator_required
    def nas_page():
        return render_template('nas.html')

    # ── İstatistik API'ları ────────────────────────────────────

    @app.route('/api/stats/chart')
    @login_required
    def api_stats_chart():
        try:
            hours = int(request.args.get('hours', 24))
            hours = max(1, min(168, hours))  # 1-168 saat arası
            raw = persistence.get_hourly_stats(hours=hours) if hasattr(persistence, 'get_hourly_stats') else []
            # Boş saatleri de dahil et — son N saatin tamamını doldur
            from datetime import datetime, timezone, timedelta
            now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
            hour_map = {}
            for row in raw:
                hour_map[row['hour_bucket'][:13]] = row  # 'YYYY-MM-DDTHH' key
            result_hours = []
            for i in range(hours - 1, -1, -1):
                dt = now - timedelta(hours=i)
                key = dt.strftime('%Y-%m-%dT%H')
                entry = hour_map.get(key, {})
                result_hours.append({
                    'hour': dt.isoformat(),
                    'hour_label': dt.strftime('%H:00'),
                    'accept_count': entry.get('accept_count', 0),
                    'reject_count': entry.get('reject_count', 0),
                    'total_count':  entry.get('total_count', 0),
                })
            return jsonify({'ok': True, 'hours': result_hours, 'period_hours': hours})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/stats/top-devices')
    @login_required
    def api_stats_top_devices():
        try:
            hours = int(request.args.get('hours', 24))
            limit = int(request.args.get('limit', 10))
            order = str(request.args.get('order', 'desc')).strip().lower()
            if order == 'asc' and hasattr(persistence, 'get_least_devices'):
                devices = persistence.get_least_devices(limit=limit, hours=hours)
            else:
                devices = persistence.get_top_devices(limit=limit, hours=hours) if hasattr(persistence, 'get_top_devices') else []
            desc_map = _get_descriptions_map()
            for d in devices:
                cid = str(d.get('calling_station_id', '')).strip()
                if not d.get('description') and cid in desc_map:
                    d['description'] = desc_map[cid]
                d.setdefault('description', '')
            return jsonify({'ok': True, 'devices': devices, 'period_hours': hours})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/stats/least-devices')
    @login_required
    def api_stats_least_devices():
        try:
            hours_arg = request.args.get('hours')
            hours = int(hours_arg) if hours_arg and str(hours_arg).isdigit() and int(hours_arg) > 0 else None
            limit = int(request.args.get('limit', 10))
            devices = persistence.get_least_devices(limit=limit, hours=hours) if hasattr(persistence, 'get_least_devices') else []
            desc_map = _get_descriptions_map()
            leases_map = radius.ip_manager.list_leases() if hasattr(radius, 'ip_manager') else {}
            for d in devices:
                cid = str(d.get('calling_station_id', '')).strip()
                if not d.get('description') and cid in desc_map:
                    d['description'] = desc_map[cid]
                if not d.get('last_ip') and cid in leases_map:
                    d['last_ip'] = leases_map[cid]
                d.setdefault('description', '')
            return jsonify({'ok': True, 'devices': devices, 'period_hours': hours})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    # ── NAS Whitelist API'ları ─────────────────────────────────

    @app.route('/api/nas', methods=['GET'])
    @login_required
    def api_nas_list():
        try:
            nas_list = persistence.load_all_nas() if hasattr(persistence, 'load_all_nas') else []
            return jsonify({'ok': True, 'nas_list': nas_list, 'count': len(nas_list),
                           'open_mode': len(nas_list) == 0})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/nas', methods=['POST'])
    @operator_required
    def api_nas_add():
        try:
            body = request.get_json(silent=True) or {}
            ip_str = str(body.get('ip_address', '')).strip()
            desc   = str(body.get('description', '')).strip()
            if not ip_str:
                return (jsonify({'ok': False, 'message': 'IP adresi zorunludur.'}), 400)
            # IPv4 doğrulama
            import ipaddress as _ipaddress
            try:
                _ipaddress.IPv4Address(ip_str)
            except ValueError:
                return (jsonify({'ok': False, 'message': f"Geçersiz IPv4 adresi: '{ip_str}'"}), 400)
            persistence.save_nas(ip_str, desc)
            persistence.log_audit(session.get('user'), 'NAS_ADD',
                f"NAS cihazı eklendi: {ip_str} ({desc or '-'})", target=ip_str, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"NAS '{ip_str}' başarıyla eklendi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/nas/<path:ip_address>', methods=['DELETE'])
    @operator_required
    def api_nas_delete(ip_address):
        try:
            persistence.delete_nas(ip_address)
            persistence.log_audit(session.get('user'), 'NAS_DELETE',
                f"NAS cihazı silindi: {ip_address}", target=ip_address, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"NAS '{ip_address}' silindi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    # ── Accounting API'ları ────────────────────────────────────

    @app.route('/api/accounting/stats')
    @login_required
    def api_accounting_stats():
        try:
            acct_ctrl = getattr(app, 'accounting_controller', None)
            if acct_ctrl:
                stats = acct_ctrl.get_stats()
            else:
                stats = {'accounting_total': 0, 'accounting_start': 0,
                        'accounting_stop': 0, 'accounting_interim': 0, 'active_sessions': 0}
            db_sessions = persistence.get_active_accounting_sessions() if hasattr(persistence, 'get_active_accounting_sessions') else []
            return jsonify({'ok': True, **stats, 'db_active_sessions': len(db_sessions)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/accounting/sessions')
    @login_required
    def api_accounting_sessions():
        try:
            acct_ctrl = getattr(app, 'accounting_controller', None)
            if acct_ctrl and acct_ctrl.get_session_manager():
                sessions = list(acct_ctrl.get_session_manager().get_active_sessions().values())
            else:
                sessions = persistence.get_active_accounting_sessions() if hasattr(persistence, 'get_active_accounting_sessions') else []
            return jsonify({'ok': True, 'sessions': sessions, 'count': len(sessions)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/healthz', methods=['GET'])

    @app.route('/api/health', methods=['GET'])
    def api_health():
        try:
            ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
            is_running = ctrl.is_running() if ctrl and hasattr(ctrl, 'is_running') else True
            uptime_sec = time.time() - getattr(app, 'start_time', time.time())
            db_ok = True
            try:
                persistence.load_setting('health_ping', 'ok')
            except Exception:
                db_ok = False
            return jsonify({'status': 'healthy' if is_running and db_ok else 'degraded', 'uptime_seconds': round(uptime_sec), 'uptime_formatted': format_duration(uptime_sec), 'database': 'ok' if db_ok else 'error', 'radius_service': 'running' if is_running else 'stopped', 'active_leases': len(radius.ip_manager.list_leases()), 'authorized_numbers': radius.whitelist_mgr.count(), 'active_authorized_numbers': radius.whitelist_mgr.active_count(), 'available_ips': radius.ip_manager.available_count(), 'version': '1.0.0-prod'})
        except Exception as e:
            return (jsonify({'status': 'unhealthy', 'message': str(e)}), 500)

    @app.route('/api/backup/create', methods=['POST'])
    @admin_required
    def api_backup_create():
        try:
            backup_path = persistence.backup_database()
            stat = os.stat(backup_path)
            persistence.log_audit(session.get('user'), 'BACKUP_CREATE', f'Manuel veritabanı yedeği alındı: {os.path.basename(backup_path)}', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Veritabanı yedeği başarıyla alındı.', 'filename': os.path.basename(backup_path), 'size_kb': round(stat.st_size / 1024, 1)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/backup/download', methods=['GET'])
    @admin_required
    def api_backup_download():
        try:
            backup_path = persistence.backup_database()
            persistence.log_audit(session.get('user'), 'BACKUP_DOWNLOAD', f'Canlı veritabanı yedeği indirildi: {os.path.basename(backup_path)}', ip_address=request.remote_addr)
            return send_file(backup_path, as_attachment=True, download_name=f"radius_server_{time.strftime('%Y%m%d_%H%M%S')}.db", mimetype='application/x-sqlite3')
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/backup/list', methods=['GET'])
    @admin_required
    def api_backup_list():
        try:
            backups = persistence.list_backups()
            return jsonify({'ok': True, 'backups': backups, 'count': len(backups)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/audit', methods=['GET'])
    @login_required
    def api_audit_list():
        try:
            page = int(request.args.get('page', 1))
            page_size = int(request.args.get('page_size', 25))
            action = request.args.get('action')
            user = request.args.get('user')
            q = request.args.get('q')
            paged_data = persistence.list_audit_logs_paged(page=page, page_size=page_size, action_filter=action, username_filter=user, search_query=q)
            desc_map = _get_descriptions_map()
            for row in paged_data.get('logs', []):
                t = str(row.get('target', '')).strip()
                row['target_description'] = desc_map.get(t, '')
            return jsonify({'ok': True, **paged_data})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/audit/csv', methods=['GET'])
    @login_required
    def api_audit_csv():
        try:
            csv_data = persistence.export_audit_logs_csv()
            ts = time.strftime('%Y%m%d_%H%M%S')
            persistence.log_audit(session.get('user'), 'AUDIT_EXPORT', 'Denetim izi raporu CSV olarak indirildi.', ip_address=request.remote_addr)
            return Response(csv_data, mimetype='text/csv; charset=utf-8-sig', headers={'Content-Disposition': f'attachment; filename=radius_denetim_izi_{ts}.csv'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/settings/secret', methods=['GET'])
    @login_required
    def api_settings_get_secret():
        try:
            sec = ''
            if hasattr(app, 'radius_server_thread') and app.radius_server_thread:
                sec = app.radius_server_thread.get_secret()
            else:
                sec = persistence.load_setting('shared_secret', config.get('secret', 'radius-shared-secret-2026'))
            return jsonify({'ok': True, 'secret': sec, 'length': len(sec)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/settings/secret', methods=['POST'])
    @admin_required
    def api_settings_update_secret():
        try:
            body = request.get_json(silent=True) or {}
            new_sec = body.get('new_secret', '').strip()
            if not new_sec:
                return (jsonify({'ok': False, 'message': 'Shared Secret boş olamaz.'}), 400)
            if len(new_sec) < 4:
                return (jsonify({'ok': False, 'message': 'Shared Secret en az 4 karakter olmalıdır.'}), 400)
            if hasattr(app, 'radius_server_thread') and app.radius_server_thread:
                app.radius_server_thread.set_secret(new_sec)
            persistence.save_setting('shared_secret', new_sec)
            config['secret'] = new_sec
            config['secret_len'] = len(new_sec)
            persistence.log_audit(session.get('user'), 'SECRET_UPDATE', f'RADIUS Shared Secret (Gizli Anahtarı) güncellendi (Uzunluk: {len(new_sec)} karakter).', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Shared Secret (RADIUS Gizli Anahtarı) başarıyla güncellendi.', 'secret_len': len(new_sec)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/service/status', methods=['GET'])
    @login_required
    def api_service_status():
        try:
            ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
            is_running = ctrl.is_running() if ctrl and hasattr(ctrl, 'is_running') else True
            return jsonify({'ok': True, 'running': is_running, 'host': config.get('host', '0.0.0.0'), 'port': config.get('port', 1812)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/service/start', methods=['POST'])
    @admin_required
    def api_service_start():
        try:
            ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
            acct_ctrl = getattr(app, 'accounting_controller', None)
            if ctrl and hasattr(ctrl, 'is_running') and ctrl.is_running():
                return (jsonify({'ok': False, 'message': 'RADIUS servisi zaten çalışır durumda.', 'message_en': 'RADIUS service is already running.'}), 400)
            if ctrl and hasattr(ctrl, 'start'):
                ctrl.start()
                if acct_ctrl and hasattr(acct_ctrl, 'start'):
                    acct_ctrl.start()
                persistence.log_audit(session.get('user'), 'SERVICE_START', 'RADIUS UDP 1812/1813 servisleri başlatıldı.', ip_address=request.remote_addr)
                return jsonify({'ok': True, 'message': 'RADIUS servisi (UDP 1812/1813) başarıyla başlatıldı.', 'message_en': 'RADIUS service (UDP 1812/1813) started successfully.'})
            return (jsonify({'ok': False, 'message': 'Servis yöneticisi hazır değil.', 'message_en': 'Service manager is not ready.'}), 500)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/service/stop', methods=['POST'])
    @admin_required
    def api_service_stop():
        try:
            ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
            acct_ctrl = getattr(app, 'accounting_controller', None)
            if ctrl and hasattr(ctrl, 'is_running') and (not ctrl.is_running()):
                return (jsonify({'ok': False, 'message': 'RADIUS servisi zaten durdurulmuş durumda.', 'message_en': 'RADIUS service is already stopped.'}), 400)
            if ctrl and hasattr(ctrl, 'stop'):
                ctrl.stop()
                if acct_ctrl and hasattr(acct_ctrl, 'stop'):
                    acct_ctrl.stop()
                persistence.log_audit(session.get('user'), 'SERVICE_STOP', 'RADIUS UDP 1812/1813 servisleri durduruldu.', ip_address=request.remote_addr)
                return jsonify({'ok': True, 'message': 'RADIUS servisi (UDP 1812/1813) durduruldu.', 'message_en': 'RADIUS service (UDP 1812/1813) stopped.'})
            return (jsonify({'ok': False, 'message': 'Servis yöneticisi hazır değil.', 'message_en': 'Service manager is not ready.'}), 500)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/service/restart', methods=['POST'])
    @admin_required
    def api_service_restart():
        try:
            ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
            acct_ctrl = getattr(app, 'accounting_controller', None)
            if ctrl and hasattr(ctrl, 'restart'):
                ctrl.restart()
                if acct_ctrl and hasattr(acct_ctrl, 'restart'):
                    acct_ctrl.restart()
                persistence.log_audit(session.get('user'), 'SERVICE_RESTART', 'RADIUS UDP 1812/1813 servisleri yeniden başlatıldı.', ip_address=request.remote_addr)
                return jsonify({'ok': True, 'message': 'RADIUS servisi (UDP 1812/1813) yeniden başlatıldı.', 'message_en': 'RADIUS service (UDP 1812/1813) restarted successfully.'})
            return (jsonify({'ok': False, 'message': 'Servis yöneticisi hazır değil.', 'message_en': 'Service manager is not ready.'}), 500)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/users', methods=['GET'])
    @app.route('/api/settings/users', methods=['GET'])
    @login_required
    def api_settings_list_users():
        try:
            users = persistence.load_all_users()
            safe_users = [{'username': u['username'], 'role': u['role'], 'full_name': u.get('full_name', ''), 'created_at': u.get('created_at', '')} for u in users]
            return jsonify(safe_users)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/users', methods=['POST'])
    @app.route('/api/users/add', methods=['POST'])
    @app.route('/api/settings/users', methods=['POST'])
    @operator_required
    def api_settings_add_user():
        try:
            body = request.get_json(silent=True) or {}
            username = body.get('username', '').strip()
            password = body.get('password', '')
            raw_role = body.get('role', 'operator').strip().lower()
            full_name = body.get('full_name', '').strip()
            if not username or not password:
                return (jsonify({'ok': False, 'message': 'Kullanıcı adı ve şifre zorunludur.'}), 400)
            if len(password) < 6:
                return (jsonify({'ok': False, 'message': 'Şifre en az 6 karakter uzunluğunda olmalıdır.'}), 400)
            
            role = 'operator' if raw_role in ('operator', 'moderator') else raw_role
            if role not in (ROLE_ADMIN, 'operator', ROLE_AUDITOR, 'viewer'):
                role = 'operator'
            
            existing = persistence.get_user(username)
            if existing:
                return (jsonify({'ok': False, 'message': f"'{username}' kullanıcı adı zaten sistemde kayıtlı."}), 400)

            password_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
            persistence.save_user(username, password_hash, role=role, full_name=full_name)
            config['users'][username] = password_hash
            
            role_labels = {
                'admin': 'Yönetici (Admin)',
                'operator': 'Operatör (Yönetici)',
                'moderator': 'Operatör (Yönetici)',
                'auditor': 'Denetçi (Auditor)',
                'viewer': 'İzleyici (Viewer)'
            }
            role_label = role_labels.get(role, 'Kullanıcı')
            persistence.log_audit(session.get('user'), 'USER_CREATE', f"Yeni {role_label} oluşturuldu: {username} ({full_name or '-'}).", target=username, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"{role_label} '{username}' başarıyla eklendi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/users/<username>', methods=['DELETE'])
    @app.route('/api/settings/users/<username>', methods=['DELETE'])
    @operator_required
    def api_settings_delete_user(username):
        try:
            if username == session.get('user'):
                return (jsonify({'ok': False, 'message': 'Kendi hesabınızı silemezsiniz.'}), 400)
            all_users = persistence.load_all_users()
            admins = [u for u in all_users if u['role'] == ROLE_ADMIN]
            user_to_del = persistence.get_user(username)
            if user_to_del and user_to_del['role'] == ROLE_ADMIN and (len(admins) <= 1):
                return (jsonify({'ok': False, 'message': 'Sistemdeki son Yönetici (Admin) hesabını silemezsiniz.'}), 400)
            persistence.delete_user(username)
            if username in config.get('users', {}):
                del config['users'][username]
            persistence.log_audit(session.get('user'), 'USER_DELETE', f'Kullanıcı hesabı silindi: {username}.', target=username, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"Kullanıcı '{username}' başarıyla silindi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/user/change-password', methods=['POST'])
    @app.route('/api/settings/change-password', methods=['POST'])
    @login_required
    def api_settings_change_password():
        try:
            body = request.get_json(silent=True) or {}
            current_pass = body.get('current_password', '')
            new_pass = body.get('new_password', '')
            username = session.get('user')
            if not current_pass or not new_pass:
                return (jsonify({'ok': False, 'message': 'Mevcut şifre ve yeni şifre alanları zorunludur.'}), 400)
            if len(new_pass) < 6:
                return (jsonify({'ok': False, 'message': 'Yeni şifre en az 6 karakter uzunluğunda olmalıdır.'}), 400)
            user = persistence.get_user(username)
            if not user:
                return (jsonify({'ok': False, 'message': 'Kullanıcı kaydı bulunamadı.'}), 404)
            cur_hash = hashlib.sha256(current_pass.encode('utf-8')).hexdigest()
            if cur_hash != user.get('password_hash'):
                return (jsonify({'ok': False, 'message': 'Girdiğiniz mevcut şifre hatalı.'}), 400)
            new_hash = hashlib.sha256(new_pass.encode('utf-8')).hexdigest()
            persistence.save_user(username, new_hash, role=user.get('role', ROLE_MODERATOR), full_name=user.get('full_name', ''))
            config['users'][username] = new_hash
            persistence.log_audit(username, 'PASSWORD_CHANGE', 'Kullanıcı kendi şifresini başarıyla güncelledi.', target=username, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Şifreniz başarıyla değiştirildi.'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/settings/users/<username>/reset-password', methods=['POST'])
    @admin_required
    def api_settings_admin_reset_password(username):
        try:
            body = request.get_json(silent=True) or {}
            new_pass = body.get('new_password', '')
            if not new_pass:
                return (jsonify({'ok': False, 'message': 'Yeni şifre belirtilmedi.'}), 400)
            if len(new_pass) < 6:
                return (jsonify({'ok': False, 'message': 'Yeni şifre en az 6 karakter uzunluğunda olmalıdır.'}), 400)
            user = persistence.get_user(username)
            if not user:
                return (jsonify({'ok': False, 'message': f"'{username}' kullanıcısı bulunamadı."}), 404)
            new_hash = hashlib.sha256(new_pass.encode('utf-8')).hexdigest()
            persistence.save_user(username, new_hash, role=user.get('role', ROLE_MODERATOR), full_name=user.get('full_name', ''))
            config['users'][username] = new_hash
            persistence.log_audit(session.get('user'), 'ADMIN_RESET_PASSWORD', f"Yönetici tarafından '{username}' kullanıcısının şifresi sıfırlandı.", target=username, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': f"'{username}' kullanıcısının şifresi başarıyla güncellendi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/integrations/syslog', methods=['GET'])
    @app.route('/api/settings/syslog', methods=['GET'])
    @login_required
    def api_settings_syslog_get():
        try:
            sf = getattr(app, 'syslog_forwarder', None)
            config_data = sf.get_config() if sf else {'enabled': False, 'host': '', 'port': 514, 'protocol': 'UDP', 'facility': 'LOCAL0'}
            return jsonify({'ok': True, 'config': config_data})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/integrations/syslog', methods=['POST'])
    @app.route('/api/settings/syslog', methods=['POST'])
    @operator_required
    def api_settings_syslog_post():
        try:
            body = request.get_json(silent=True) or {}
            enabled = bool(body.get('enabled', False))
            host = str(body.get('host', '')).strip()
            port = int(body.get('port', 514))
            protocol = str(body.get('protocol', 'UDP')).strip().upper()
            if protocol not in ('UDP', 'TCP'):
                protocol = 'UDP'
            raw_fac = str(body.get('facility', 'LOCAL0')).strip().upper()
            fac_map = {
                '0': 'KERN', '1': 'USER', '2': 'MAIL', '3': 'DAEMON', '4': 'AUTH',
                '5': 'SYSLOG', '6': 'LPR', '7': 'NEWS', '8': 'UUCP', '9': 'CRON',
                '10': 'AUTHPRIV', '11': 'FTP', '16': 'LOCAL0', '17': 'LOCAL1',
                '18': 'LOCAL2', '19': 'LOCAL3', '20': 'LOCAL4', '21': 'LOCAL5',
                '22': 'LOCAL6', '23': 'LOCAL7'
            }
            facility = fac_map.get(raw_fac, raw_fac)
            if facility not in ('KERN', 'USER', 'MAIL', 'DAEMON', 'AUTH', 'SYSLOG', 'LPR', 'NEWS', 'UUCP', 'CRON', 'AUTHPRIV', 'FTP', 'LOCAL0', 'LOCAL1', 'LOCAL2', 'LOCAL3', 'LOCAL4', 'LOCAL5', 'LOCAL6', 'LOCAL7'):
                facility = 'LOCAL0'

            sf = getattr(app, 'syslog_forwarder', None)
            was_enabled = sf.enabled if sf else (persistence.load_setting('syslog_enabled', '0') in ('1', 'true', 'True'))
            user = session.get('user', 'admin')
            status_txt = 'Aktif' if enabled else 'Devre Dışı'
            action_code = 'SYSLOG_ENABLE' if enabled else ('SYSLOG_DISABLE' if was_enabled else 'SYSLOG_UPDATE')
            log_detail = f"Uzak Syslog ayarları '{user}' tarafından güncellendi ({status_txt}, Hedef: {host}:{port} {protocol}, Facility: {facility})."

            # Son kapatma logunu kapanmadan hemen önce ilet
            if (not enabled) and was_enabled and sf:
                target_host = host or sf.host
                target_port = port or sf.port
                if target_host:
                    sf.send_immediate(
                        severity='NOTICE',
                        tag='RADIUS-AUDIT',
                        message=f'AUDIT-TRAIL action={action_code} user={user} client_ip={get_client_ip()} target={target_host}:{target_port} details="{log_detail}"',
                        host=target_host, port=target_port, protocol=protocol, facility=facility
                    )

            if sf:
                sf.update_config(enabled=enabled, host=host, port=port, protocol=protocol, facility=facility)
            else:
                persistence.save_setting('syslog_enabled', '1' if enabled else '0')
                persistence.save_setting('syslog_host', host)
                persistence.save_setting('syslog_port', str(port))
                persistence.save_setting('syslog_proto', protocol)
                persistence.save_setting('syslog_facility', facility)

            persistence.log_audit(user, action_code, log_detail, target=f'{host}:{port}' if host else '-', ip_address=get_client_ip())
            return jsonify({'ok': True, 'enabled': enabled, 'message': f'Syslog iletimi {status_txt} olarak kaydedildi.'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/integrations/syslog/toggle', methods=['POST'])
    @app.route('/api/settings/syslog/toggle', methods=['POST'])
    @operator_required
    def api_settings_syslog_toggle():
        try:
            body = request.get_json(silent=True) or {}
            sf = getattr(app, 'syslog_forwarder', None)
            was_enabled = sf.enabled if sf else (persistence.load_setting('syslog_enabled', '0') in ('1', 'true', 'True'))
            new_state = bool(body['enabled']) if 'enabled' in body else (not was_enabled)
            
            host = sf.host if sf else (persistence.load_setting('syslog_host', '') or '')
            port = sf.port if sf else int(persistence.load_setting('syslog_port', '514') or 514)
            protocol = sf.protocol if sf else (persistence.load_setting('syslog_proto', 'UDP') or 'UDP')
            facility = sf.facility if sf else (persistence.load_setting('syslog_facility', 'LOCAL0') or 'LOCAL0')
            user = session.get('user', 'admin')

            status_txt = 'Aktif' if new_state else 'Devre Dışı'
            action_code = 'SYSLOG_ENABLE' if new_state else 'SYSLOG_DISABLE'
            log_detail = f"Syslog aktarımı '{user}' kullanıcısı tarafından {status_txt.lower()} duruma getirildi (Hedef: {host}:{port} {protocol})."

            # Son kapatma logunu kapanmadan hemen önce ilet
            if (not new_state) and was_enabled and sf and host:
                sf.send_immediate(
                    severity='NOTICE',
                    tag='RADIUS-AUDIT',
                    message=f'AUDIT-TRAIL action={action_code} user={user} client_ip={get_client_ip()} target={host}:{port} details="{log_detail}"',
                    host=host, port=port, protocol=protocol, facility=facility
                )

            if sf:
                sf.update_config(enabled=new_state, host=host, port=port, protocol=protocol, facility=facility)
            else:
                persistence.save_setting('syslog_enabled', '1' if new_state else '0')

            persistence.log_audit(user, action_code, log_detail, target=f'{host}:{port}' if host else '-', ip_address=get_client_ip())
            return jsonify({'ok': True, 'enabled': new_state, 'message': f'Syslog aktarımı {status_txt} yapıldı.'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/integrations/syslog/test', methods=['POST'])
    @app.route('/api/settings/syslog/test', methods=['POST'])
    @operator_required
    def api_settings_syslog_test():
        try:
            body = request.get_json(silent=True) or {}
            host = str(body.get('host', '')).strip()
            port = int(body.get('port', 514))
            protocol = str(body.get('protocol', 'UDP')).strip().upper()
            if protocol not in ('UDP', 'TCP'):
                protocol = 'UDP'
            raw_fac = str(body.get('facility', 'LOCAL0')).strip().upper()
            fac_map = {
                '0': 'KERN', '1': 'USER', '2': 'MAIL', '3': 'DAEMON', '4': 'AUTH',
                '5': 'SYSLOG', '6': 'LPR', '7': 'NEWS', '8': 'UUCP', '9': 'CRON',
                '10': 'AUTHPRIV', '11': 'FTP', '16': 'LOCAL0', '17': 'LOCAL1',
                '18': 'LOCAL2', '19': 'LOCAL3', '20': 'LOCAL4', '21': 'LOCAL5',
                '22': 'LOCAL6', '23': 'LOCAL7'
            }
            facility = fac_map.get(raw_fac, raw_fac)
            if facility not in ('KERN', 'USER', 'MAIL', 'DAEMON', 'AUTH', 'SYSLOG', 'LPR', 'NEWS', 'UUCP', 'CRON', 'AUTHPRIV', 'FTP', 'LOCAL0', 'LOCAL1', 'LOCAL2', 'LOCAL3', 'LOCAL4', 'LOCAL5', 'LOCAL6', 'LOCAL7'):
                facility = 'LOCAL0'

            sf = getattr(app, 'syslog_forwarder', None)
            if not sf:
                from syslog_forwarder import SyslogForwarder
                sf = SyslogForwarder(persistence=persistence)
            ok, msg = sf.test_connection(host=host, port=port, protocol=protocol, facility=facility)
            if ok:
                persistence.log_audit(session.get('user'), 'SYSLOG_TEST', f'Uzak Syslog sunucusuna test paketi yollandı: {host}:{port} ({protocol}, {facility})', target=f'{host}:{port}', ip_address=request.remote_addr)
                return jsonify({
                    'ok': True,
                    'message': msg,
                    'message_en': f"Test packet was successfully delivered to destination '{host}:{port}' ({protocol})."
                })
            return (jsonify({'ok': False, 'message': msg, 'message_en': f"Failed to deliver test packet: {msg}"}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/branding', methods=['GET'])
    @app.route('/api/settings/branding', methods=['GET'])
    @login_required
    def api_settings_branding_get():
        try:
            branding = persistence.get_branding() if hasattr(persistence, 'get_branding') else {}
            return jsonify({'ok': True, 'branding': branding})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/branding', methods=['POST'])
    @app.route('/api/settings/branding', methods=['POST'])
    @operator_required
    def api_settings_branding_post():
        try:
            body = request.get_json(silent=True) or {}
            if hasattr(persistence, 'save_branding'):
                persistence.save_branding(body)
            persistence.log_audit(session.get('user'), 'BRANDING_UPDATE', 'Arayüz ve kurumsal kimlik / logo ayarları güncellendi.', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Kurumsal kimlik ve arayüz ayarları başarıyla kaydedildi.', 'branding': persistence.get_branding()})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/branding/reset', methods=['POST'])
    @app.route('/api/settings/branding/reset', methods=['POST'])
    @operator_required
    def api_settings_branding_reset():
        try:
            if hasattr(persistence, 'reset_branding'):
                persistence.reset_branding()
            persistence.log_audit(session.get('user'), 'BRANDING_RESET', 'Kurumsal kimlik ve arayüz ayarları varsayılana sıfırlandı.', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Kurumsal kimlik ayarları varsayılan değerlere sıfırlandı.', 'branding': persistence.get_branding()})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)


    @app.route('/api/settings', methods=['POST'])
    @operator_required
    def api_settings_general_save():
        try:
            body = request.get_json(silent=True) or {}
            server_name = body.get('server_name')
            if server_name:
                persistence.save_setting('server_name', server_name)
            lease_time = body.get('lease_time')
            if lease_time:
                persistence.save_setting('lease_time', int(lease_time))
            backup_interval = body.get('backup_interval')
            if backup_interval:
                persistence.save_setting('backup_interval', int(backup_interval))
            primary_subnet = body.get('primary_subnet') or body.get('subnet')
            if primary_subnet:
                primary_subnet = primary_subnet.strip()
                if hasattr(radius.ip_manager, 'set_primary_pool'):
                    radius.ip_manager.set_primary_pool(primary_subnet)
                persistence.save_pool(primary_subnet)
                persistence.save_setting('primary_subnet', primary_subnet)
            secret = body.get('secret')
            if secret:
                ctrl = getattr(app, 'radius_controller', getattr(app, 'radius_server_thread', None))
                if ctrl and hasattr(ctrl, 'set_secret'):
                    ctrl.set_secret(secret)
                acct_ctrl = getattr(app, 'accounting_controller', None)
                if acct_ctrl and hasattr(acct_ctrl, 'set_secret'):
                    acct_ctrl.set_secret(secret)
                persistence.save_setting('shared_secret', secret)
                config['secret'] = secret
                config['secret_len'] = len(secret)
            persistence.log_audit(session.get('user'), 'CONFIG_UPDATE', f'Sistem ve RADIUS ayarları güncellendi (Birincil Havuz: {primary_subnet or radius.ip_manager.subnet}).', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': 'Ayarlar başarıyla kaydedildi ve uygulandı.', 'primary_subnet': str(radius.ip_manager.subnet)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/stats')
    @login_required
    def api_stats():
        try:
            stats = radius.get_stats()
            stats['logged_requests'] = len(request_log.get_all())
            return jsonify(stats)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/leases')
    @login_required
    def api_leases():
        try:
            leases_dict = radius.ip_manager.list_leases()
            desc_map = _get_descriptions_map()
            leases_list = [{'calling_station_id': k, 'ip': v, 'description': desc_map.get(k, '')} for k, v in leases_dict.items()]
            return jsonify(leases_list)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/leases/<path:calling_id>/revoke', methods=['POST'])
    @operator_required
    def api_lease_revoke(calling_id):
        try:
            revoked = radius.admin_revoke_ip(calling_id)
            persistence.delete_lease(calling_id)
            ok = revoked is not None
            message = f'IP {revoked} başarıyla serbest bırakıldı.' if ok else f"ID '{calling_id}' için aktif kira bulunamadı."
            if ok:
                persistence.log_audit(session.get('user'), 'LEASE_REVOKE', f'Cihaz IP kirası sonlandırıldı: {calling_id} (Boşa Çıkan IP: {revoked}).', target=calling_id, ip_address=request.remote_addr)
            return jsonify({'ok': ok, 'message': message, 'revoked_ip': revoked})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/leases/<path:calling_id>/change-ip', methods=['POST'])
    @operator_required
    def api_lease_change_ip(calling_id):
        try:
            body = request.get_json(silent=True) or {}
            raw_ip = body.get('new_ip', '')
            new_ip = validate_ipv4_address(raw_ip) if raw_ip else None
            new = radius.admin_change_ip(calling_id, new_ip)
            persistence.save_lease(calling_id, new)
            user_rep = radius.attr_manager.get_user_specific_reply(calling_id)
            if user_rep and 'Framed-IP-Address' in user_rep:
                user_rep['Framed-IP-Address'] = new
                radius.attr_manager.set_user_reply(calling_id, user_rep)
                persistence.save_user_profile(calling_id, 'reply', user_rep)
            persistence.log_audit(session.get('user'), 'LEASE_CHANGE_IP', f'Cihaza yeni sabit IP atandı: {calling_id} -> {new}.', target=calling_id, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'new_ip': new, 'message': f'Yeni sabit IP atandı: {new}'})
        except ValueError as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/leases/add', methods=['POST'])
    @operator_required
    def api_lease_add():
        try:
            body = request.get_json(silent=True) or {}
            raw_cid = body.get('calling_station_id', '').strip()
            raw_ip = body.get('ip', '').strip()
            raw_desc = str(body.get('description') or '').strip()
            cid = validate_calling_station_id(raw_cid)
            ip = validate_ipv4_address(raw_ip) if raw_ip else None
            if ip:
                assigned_ip = radius.ip_manager.assign_static_ip(cid, ip)
            else:
                assigned_ip = radius.ip_manager.assign_ip(cid)
            persistence.save_lease(cid, assigned_ip)
            if raw_desc:
                existing_rec = radius.whitelist_mgr.get_number(cid)
                if existing_rec:
                    radius.admin_update_authorized_number_description(cid, raw_desc)
                    persistence.update_authorized_number_description(cid, raw_desc)
                else:
                    radius.admin_add_authorized_number(cid, raw_desc, True)
                    persistence.save_authorized_number(cid, raw_desc, True)
            user_rep = radius.attr_manager.get_user_specific_reply(cid)
            if user_rep and 'Framed-IP-Address' in user_rep:
                user_rep['Framed-IP-Address'] = assigned_ip
                radius.attr_manager.set_user_reply(cid, user_rep)
                persistence.save_user_profile(cid, 'reply', user_rep)
            persistence.log_audit(session.get('user'), 'LEASE_ADD', f'Manuel sabit IP tahsisi yapıldı: {cid} -> {assigned_ip}.', target=cid, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'assigned_ip': assigned_ip, 'message': f'Sabit IP {assigned_ip} kalıcı olarak atandı.'})
        except ValueError as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/pools', methods=['GET'])
    @login_required
    def api_pools_list():
        try:
            pools = radius.admin_list_pools()
            return jsonify(pools)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/pools', methods=['POST'])
    @app.route('/api/pools/add', methods=['POST'])
    @admin_required
    def api_pools_add():
        try:
            body = request.get_json(silent=True) or {}
            subnet = body.get('subnet', '').strip()
            if not subnet:
                return (jsonify({'ok': False, 'message': 'Subnet adresi zorunludur.'}), 400)
            added = radius.admin_add_pool(subnet)
            persistence.save_pool(str(added))
            persistence.log_audit(session.get('user'), 'POOL_ADD', f'Yeni IP havuzu eklendi: {added}.', target=str(added), ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': f'Havuz başarıyla eklendi: {added}', 'subnet': str(added)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/pools/<path:subnet>', methods=['DELETE'])
    @app.route('/api/pools/delete/<path:subnet>', methods=['POST', 'DELETE'])
    @admin_required
    def api_pools_delete(subnet):
        try:
            force = request.args.get('force', 'false').lower() in ('true', '1')
            removed = radius.admin_remove_pool(subnet, force=force)
            persistence.delete_pool(str(removed))
            persistence.log_audit(session.get('user'), 'POOL_REMOVE', f'IP havuzu silindi: {removed}.', target=str(removed), ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': f'Havuz başarıyla silindi: {removed}', 'subnet': str(removed)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/pools/<path:subnet>/map', methods=['GET'])
    @app.route('/api/pools/map', methods=['GET'])
    @login_required
    def api_pools_map(subnet=None):
        try:
            subnet_param = subnet or request.args.get('subnet')
            if not subnet_param:
                subnets = radius.ip_manager.subnets
                if not subnets:
                    return (jsonify({'ok': False, 'message': 'Tanımlı IP havuzu bulunamadı.'}), 400)
                net = subnets[0]
            else:
                net = ipaddress.IPv4Network(subnet_param.strip(), strict=False)

            total_hosts = max(0, net.num_addresses - 2) if net.num_addresses > 2 else net.num_addresses
            all_hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)

            leases = radius.ip_manager.list_leases()
            rev_leases = {v: k for k, v in leases.items()}
            auth_numbers = {n['calling_station_id']: n for n in radius.admin_list_authorized_numbers()}

            used_count_total = sum((1 for ip_str in radius.ip_manager._used_ips if ipaddress.IPv4Address(ip_str) in net))
            available_count_total = max(0, total_hosts - used_count_total)

            grid = []
            for h in all_hosts:
                ip_str = str(h)
                cid = rev_leases.get(ip_str)
                is_used = ip_str in radius.ip_manager._used_ips
                status = 'available'
                desc = ''
                if is_used or cid:
                    num_info = auth_numbers.get(cid, {}) if cid else {}
                    desc = num_info.get('description', '')
                    status = 'static'
                grid.append({
                    'ip': ip_str,
                    'status': status,
                    'owner': cid,
                    'description': desc,
                    'used': (status != 'available')
                })

            return jsonify({
                'ok': True,
                'subnet': str(net),
                'total_hosts': total_hosts,
                'total_ips': total_hosts,
                'grid': grid,
                'ips': grid,
                'used_count': used_count_total,
                'available_count': available_count_total
            })
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist', methods=['GET'])
    @login_required
    def api_whitelist_list():
        try:
            numbers = radius.admin_list_authorized_numbers()
            leases = radius.ip_manager.list_leases()
            enriched = []
            for n in numbers:
                item = dict(n)
                cid = n['calling_station_id']
                assigned_ip = leases.get(cid)
                if not assigned_ip:
                    try:
                        assigned_ip = radius.ip_manager.assign_ip(cid)
                        if persistence:
                            persistence.save_lease(cid, assigned_ip)
                    except Exception:
                        assigned_ip = None
                item['assigned_ip'] = assigned_ip
                item['enabled'] = item.get('is_active', True)
                item['is_active'] = item.get('is_active', True)
                enriched.append(item)
            return jsonify({
                'ok': True,
                'mode': 'WHITELIST',
                'strict_mode': True,
                'numbers': enriched,
                'total': len(enriched),
                'active_count': sum((1 for n in enriched if n.get('is_active', True)))
            })
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/csv', methods=['GET'])
    @login_required
    def api_whitelist_csv():
        try:
            import csv, io
            numbers = radius.admin_list_authorized_numbers()
            leases = radius.ip_manager.list_leases()
            output = io.StringIO()
            writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
            writer.writerow(['calling_station_id', 'description', 'static_ip', 'is_active', 'created_at'])
            for n in numbers:
                assigned_ip = leases.get(n['calling_station_id'], '')
                static_ip = n.get('static_ip') or assigned_ip or ''
                writer.writerow([
                    n.get('calling_station_id', ''),
                    n.get('description', ''),
                    static_ip,
                    '1' if n.get('is_active', True) else '0',
                    n.get('created_at', '')
                ])
            csv_bytes = output.getvalue().encode('utf-8-sig')  # utf-8-sig = BOM for Excel compat
            from flask import make_response
            from datetime import datetime
            filename = 'whitelist_{}.csv'.format(datetime.now().strftime('%Y%m%d_%H%M%S'))
            resp = make_response(csv_bytes)
            resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
            resp.headers['Content-Disposition'] = 'attachment; filename="{}"'.format(filename)
            return resp
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 500)

    @app.route('/api/whitelist', methods=['POST'])
    @app.route('/api/whitelist/add', methods=['POST'])
    @operator_required
    def api_whitelist_add():
        try:
            body = request.get_json(silent=True) or {}
            raw_cid = str(body.get('calling_station_id') or '').strip()
            desc = str(body.get('description') or '').strip()
            is_active = bool(body.get('is_active', body.get('enabled', True)))
            raw_ip = str(body.get('static_ip') or body.get('ip') or '').strip()
            cid = validate_calling_station_id(raw_cid)
            static_ip = validate_ipv4_address(raw_ip) if raw_ip else None
            if static_ip:
                assigned_ip = radius.ip_manager.assign_static_ip(cid, static_ip)
            else:
                assigned_ip = radius.ip_manager.assign_ip(cid)
            persistence.save_lease(cid, assigned_ip)
            record = radius.admin_add_authorized_number(cid, desc, is_active)
            persistence.save_authorized_number(cid, desc, is_active)
            persistence.log_audit(session.get('user'), 'NUMBER_ADD', f"Yetkili numara eklendi: {cid} (Sabit IP: {assigned_ip}, Açıklama: {desc or '-'}).", target=cid, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': f"Numara '{cid}' başarıyla yetkilendirildi ve Sabit IP ({assigned_ip}) atandı.", 'record': record, 'assigned_ip': assigned_ip})
        except ValueError as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/bulk', methods=['POST'])
    @operator_required
    def api_whitelist_bulk_add():
        try:
            body = request.get_json(silent=True) or {}
            raw_text = body.get('lines', '').strip()
            if not raw_text:
                return (jsonify({'ok': False, 'message': 'İçerik boş olamaz.'}), 400)
            lines = raw_text.splitlines()
            valid_entries = []
            errors = []
            for idx, line in enumerate(lines, start=1):
                line_clean = line.strip()
                if not line_clean or line_clean.startswith('#'):
                    continue
                if '\t' in line_clean:
                    parts = [p.strip() for p in line_clean.split('\t')]
                elif ';' in line_clean:
                    parts = [p.strip() for p in line_clean.split(';')]
                else:
                    parts = [p.strip() for p in line_clean.split(',')]
                
                parts = [p.strip() for p in parts if p.strip()]
                if not parts:
                    continue
                
                raw_cid = parts[0]
                raw_desc = ''
                raw_ip = ''
                
                if len(parts) >= 3:
                    raw_desc = parts[1]
                    raw_ip = parts[2]
                elif len(parts) == 2:
                    # Check if second part is IPv4
                    try:
                        ipaddress.IPv4Address(parts[1])
                        raw_ip = parts[1]
                        raw_desc = ''
                    except Exception:
                        raw_desc = parts[1]
                        raw_ip = ''
                
                try:
                    cid = validate_calling_station_id(raw_cid)
                except ValueError as e:
                    errors.append(f'Satır {idx}: {str(e)}')
                    continue
                static_ip = None
                if raw_ip:
                    try:
                        static_ip = validate_ipv4_address(raw_ip)
                    except ValueError as e:
                        errors.append(f'Satır {idx}: {str(e)}')
                        continue
                valid_entries.append((cid, raw_desc, static_ip))
            if errors:
                err_msg = '<br>'.join(errors)
                return (jsonify({'ok': False, 'message': f'Toplu yüklemede {len(errors)} geçersiz girdi tespit edildi:<br>{err_msg}', 'errors': errors}), 400)
            if not valid_entries:
                return (jsonify({'ok': False, 'message': 'Geçerli bir numara satırı bulunamadı.'}), 400)

            seen_ips = {}
            for cid, desc, static_ip in valid_entries:
                if static_ip:
                    if static_ip in seen_ips:
                        errors.append(f"Mükerrer IP: '{static_ip}' hem '{seen_ips[static_ip]}' hem de '{cid}' için girilmiş.")
                    else:
                        seen_ips[static_ip] = cid
                    owner = radius.ip_manager.get_lease_owner(static_ip)
                    if owner and owner != cid:
                        errors.append(f"IP Çakışması: '{static_ip}' zaten '{owner}' numaralı cihaza tahsis edilmiş.")
            if errors:
                err_msg = '<br>'.join(errors)
                return (jsonify({'ok': False, 'message': f'Toplu yüklemede IP çakışması tespit edildi:<br>{err_msg}', 'errors': errors}), 400)

            # 1. Aşama: Manuel sabit IP belirtilen kayıtları öncelikli olarak tahsis et
            for cid, desc, static_ip in valid_entries:
                radius.admin_add_authorized_number(cid, desc, True)
                persistence.save_authorized_number(cid, desc, True)
                if static_ip:
                    radius.ip_manager.assign_static_ip(cid, static_ip)
                    persistence.save_lease(cid, static_ip)
            # 2. Aşama: IP boş bırakılan kayıtlara sıradaki ilk boş IP'yi kalıcı/sabit olarak ata
            for cid, desc, static_ip in valid_entries:
                if not static_ip:
                    assigned_ip = radius.ip_manager.assign_ip(cid)
                    persistence.save_lease(cid, assigned_ip)
            persistence.log_audit(session.get('user'), 'NUMBER_BULK_ADD', f'Toplu {len(valid_entries)} adet yetkili numara kalıcı sabit IP ile sisteme yüklendi.', ip_address=request.remote_addr)
            return jsonify({'ok': True, 'message': f'{len(valid_entries)} adet numara kalıcı Sabit IP adresleriyle başarıyla yetkilendirildi.', 'added_count': len(valid_entries)})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/<path:calling_id>', methods=['DELETE'])
    @operator_required
    def api_whitelist_delete(calling_id):
        try:
            ok = radius.admin_remove_authorized_number(calling_id)
            persistence.delete_authorized_number(calling_id)
            revoked_ip = radius.admin_revoke_ip(calling_id)
            persistence.delete_lease(calling_id)
            radius.admin_remove_user_profile(calling_id)
            persistence.delete_user_profile(calling_id)
            if ok or revoked_ip:
                details = f'Yetkili numara listeden silindi: {calling_id}'
                if revoked_ip:
                    details += f' (Tahsisli IP {revoked_ip} serbest bırakıldı)'
                persistence.log_audit(session.get('user'), 'NUMBER_DELETE', details, target=calling_id, ip_address=request.remote_addr)
            return jsonify({'ok': ok or revoked_ip is not None, 'message': f"Numara '{calling_id}' yetkili listeden ve IP tahsis tablosundan silindi." if ok or revoked_ip else 'Numara bulunamadı.', 'revoked_ip': revoked_ip})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/<path:calling_id>/toggle', methods=['POST'])
    @operator_required
    def api_whitelist_toggle(calling_id):
        try:
            new_status = radius.admin_toggle_authorized_number(calling_id)
            record = radius.whitelist_mgr.get_number(calling_id)
            if record:
                persistence.save_authorized_number(calling_id, record.get('description', ''), new_status)
            persistence.log_audit(session.get('user'), 'NUMBER_TOGGLE', f"Numara erişim durumu değiştirildi: {calling_id} -> {('Aktif' if new_status else 'Pasif')}.", target=calling_id, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'is_active': new_status, 'message': f"Numara durumu {('Aktif' if new_status else 'Pasif')} olarak güncellendi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/<path:calling_id>/description', methods=['POST', 'PUT'])
    @operator_required
    def api_whitelist_update_description(calling_id):
        try:
            body = request.get_json(silent=True) or {}
            new_desc = str(body.get('description', '')).strip()
            raw_ip = str(body.get('static_ip') or body.get('ip') or '').strip()
            assigned_ip = radius.ip_manager.get_ip(calling_id)
            if raw_ip:
                clean_ip = validate_ipv4_address(raw_ip)
                assigned_ip = radius.ip_manager.assign_static_ip(calling_id, clean_ip)
                persistence.save_lease(calling_id, assigned_ip)
                user_rep = radius.attr_manager.get_user_specific_reply(calling_id)
                if user_rep and 'Framed-IP-Address' in user_rep:
                    user_rep['Framed-IP-Address'] = assigned_ip
                    radius.attr_manager.set_user_reply(calling_id, user_rep)
                    persistence.save_user_profile(calling_id, 'reply', user_rep)
            elif not assigned_ip:
                assigned_ip = radius.ip_manager.assign_ip(calling_id)
                persistence.save_lease(calling_id, assigned_ip)
            radius.admin_update_authorized_number_description(calling_id, new_desc)
            persistence.update_authorized_number_description(calling_id, new_desc)
            persistence.log_audit(session.get('user'), 'NUMBER_DESC_UPDATE', f"Yetkili numara güncellendi: {calling_id} -> Sabit IP: {assigned_ip}, Açıklama: '{new_desc}'.", target=calling_id, ip_address=request.remote_addr)
            return jsonify({'ok': True, 'calling_station_id': calling_id, 'description': new_desc, 'assigned_ip': assigned_ip, 'message': 'Numara bilgileri ve Sabit IP başarıyla güncellendi.'})
        except ValueError as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/whitelist/mode', methods=['POST'])
    @admin_required
    def api_whitelist_set_mode():
        try:
            radius.admin_set_auth_mode('WHITELIST')
            persistence.save_setting('auth_mode', 'WHITELIST')
            return jsonify({'ok': True, 'mode': 'WHITELIST', 'message': 'Sistem kalıcı olarak Sıkı Güvenlik (Whitelist) modundadır.'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles')
    @login_required
    def api_profiles():
        try:
            profiles_data = radius.attr_manager.list_all_profiles()
            desc_map = _get_descriptions_map()
            for cid, pdata in profiles_data.items():
                if cid not in ('DEFAULT', 'default') and isinstance(pdata, dict):
                    pdata['description'] = desc_map.get(cid, '')
            return jsonify(profiles_data)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles/default/reply', methods=['POST'])
    @admin_required
    def api_profiles_default_reply():
        try:
            body = request.get_json(silent=True) or {}
            attrs = body.get('attributes', {})
            radius.attr_manager.set_default_reply(attrs, replace=True)
            persistence.save_default_profile('reply', attrs, replace=True)
            persistence.log_audit(session.get('user'), 'PROFILE_UPDATE', f'DEFAULT profil Reply attributeları güncellendi: {list(attrs.keys())}.', ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': 'DEFAULT Reply öznitelikleri başarıyla güncellendi.'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles/default/reply/delete', methods=['POST', 'DELETE'])
    @app.route('/api/profiles/default/reply/<attr_name>', methods=['DELETE'])
    @admin_required
    def api_profiles_default_reply_delete(attr_name=None):
        try:
            if not attr_name:
                body = request.get_json(silent=True) or {}
                attr_name = body.get('attr_name')
            if not attr_name:
                return (jsonify({'ok': False, 'message': 'Attribute adı belirtilmedi.'}), 400)
            ok = radius.attr_manager.remove_default_reply(attr_name)
            persistence.delete_default_attribute('reply', attr_name)
            persistence.log_audit(session.get('user'), 'PROFILE_ATTR_DELETE', f"DEFAULT profilinden '{attr_name}' attribute silindi.", target=attr_name, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"'{attr_name}' attribute başarıyla silindi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles/user/<calling_id>/reply', methods=['POST'])
    @app.route('/api/profiles/<calling_id>/reply', methods=['POST'])
    @operator_required
    def api_profiles_user_reply(calling_id):
        try:
            body = request.get_json(silent=True) or {}
            attrs = body.get('attributes', {})
            framed_ip = str(attrs.get('Framed-IP-Address') or '').strip()
            if framed_ip and framed_ip != '255.255.255.254':
                clean_fip = validate_ipv4_address(framed_ip)
                assigned_ip = radius.ip_manager.assign_static_ip(calling_id, clean_fip)
                persistence.save_lease(calling_id, assigned_ip)
                attrs['Framed-IP-Address'] = assigned_ip
            radius.attr_manager.set_user_reply(calling_id, attrs)
            persistence.save_user_profile(calling_id, 'reply', attrs)
            persistence.log_audit(session.get('user'), 'PROFILE_UPDATE', f"Kullanıcı '{calling_id}' Reply attributeları güncellendi: {list(attrs.keys())}.", target=calling_id, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"Kullanıcı '{calling_id}' Reply attributeları güncellendi."})
        except ValueError as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles/user/<calling_id>/reply/delete', methods=['POST'])
    @app.route('/api/profiles/user/<calling_id>/reply/<attr_name>', methods=['DELETE'])
    @app.route('/api/profiles/<calling_id>/reply/<attr_name>', methods=['DELETE'])
    @operator_required
    def api_profiles_user_reply_attr_delete(calling_id, attr_name=None):
        try:
            if not attr_name:
                body = request.get_json(silent=True) or {}
                attr_name = body.get('attr_name')
            if not attr_name:
                return (jsonify({'ok': False, 'message': 'Attribute adı belirtilmedi.'}), 400)
            ok = radius.attr_manager.remove_user_reply(calling_id, attr_name)
            persistence.delete_user_attribute(calling_id, 'reply', attr_name)
            persistence.log_audit(session.get('user'), 'PROFILE_ATTR_DELETE', f"Kullanıcı '{calling_id}' profilinden '{attr_name}' attribute silindi.", target=calling_id, ip_address=get_client_ip())
            return jsonify({'ok': True, 'message': f"'{attr_name}' attribute kullanıcı profilinden silindi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/profiles/user/<calling_id>/delete', methods=['POST'])
    @app.route('/api/profiles/user/<calling_id>', methods=['DELETE'])
    @app.route('/api/profiles/<calling_id>', methods=['DELETE'])
    @operator_required
    def api_profiles_user_delete(calling_id):
        try:
            ok = radius.admin_remove_user_profile(calling_id)
            persistence.delete_user_profile(calling_id)
            persistence.log_audit(session.get('user'), 'PROFILE_DELETE', f"Kullanıcı '{calling_id}' özel profili tamamen silindi.", target=calling_id, ip_address=get_client_ip())
            return jsonify({'ok': ok, 'message': f"Kullanıcı '{calling_id}' özel profili silindi."})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/logs')
    @login_required
    def api_logs():
        try:
            limit = int(request.args.get('limit', 1000))
            logs = request_log.get_last(limit)
            if not logs and persistence:
                logs = persistence.load_recent_radius_logs(limit=limit)
            desc_map = _get_descriptions_map()
            enriched = []
            for entry in logs:
                item = dict(entry)
                cid = str(item.get('calling_station_id', '')).strip()
                if not item.get('description'):
                    item['description'] = desc_map.get(cid, '')
                enriched.append(item)
            return jsonify(enriched)
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/logs/stream')
    @login_required
    def api_logs_stream():

        def event_stream():
            last_seen_id = 0
            initial = request_log.get_last(10)
            if initial:
                last_seen_id = max((e.get('id', 0) for e in initial))
            while True:
                all_entries = request_log.get_all()
                new_entries = [e for e in all_entries if e.get('id', 0) > last_seen_id]
                if new_entries:
                    desc_map = _get_descriptions_map()
                    for entry in reversed(new_entries):
                        last_seen_id = max(last_seen_id, entry.get('id', 0))
                        item = dict(entry)
                        cid = str(item.get('calling_station_id', '')).strip()
                        if not item.get('description'):
                            item['description'] = desc_map.get(cid, '')
                        yield f'data: {json.dumps(item, ensure_ascii=False)}\n\n'
                time.sleep(1.0)
        return Response(stream_with_context(event_stream()), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    @app.route('/api/logs/csv')
    @login_required
    def api_logs_csv():
        try:
            csv_content = persistence.export_radius_logs_csv(limit=10000) if persistence else request_log.to_csv()
            return Response(csv_content, mimetype='text/csv; charset=utf-8', headers={'Content-Disposition': 'attachment; filename=radius_logs.csv', 'Content-Type': 'text/csv; charset=utf-8'})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    @app.route('/api/logs/clear', methods=['POST'])
    @admin_required
    def api_logs_clear():
        try:
            deleted_count = 0
            if persistence:
                deleted_count = persistence.clear_radius_logs()
            if request_log:
                request_log.clear()
            if hasattr(radius, '_request_counter'):
                radius._request_counter = 0
                radius._accept_counter = 0
                radius._reject_counter = 0
            if persistence:
                persistence.log_audit(
                    session.get('user', 'ADMIN'),
                    'LOG_PURGE',
                    f'Tüm RADIUS erişim ve AAA logları veritabanından ve bellekten temizlendi ({deleted_count} kayıt silindi).',
                    target='radius_logs',
                    ip_address=get_client_ip()
                )
            return jsonify({'ok': True, 'message': 'Tüm erişim logları başarıyla temizlendi.', 'deleted': deleted_count})
        except Exception as e:
            return (jsonify({'ok': False, 'message': str(e)}), 400)

    return app
