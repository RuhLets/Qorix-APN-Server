import logging
import sqlite3
import threading
from typing import Any, Dict, List, Optional, Set, Tuple, Union
logger = logging.getLogger(__name__)
_TABLE_IP_LEASES = 'ip_leases'
_TABLE_IP_POOLS = 'ip_pools'
_TABLE_AUTHORIZED_NUMBERS = 'authorized_numbers'
_TABLE_SERVER_SETTINGS = 'server_settings'
_TABLE_ADMIN_USERS = 'admin_users'
_TABLE_USER_PROFILES = 'user_profiles'
_TABLE_DEFAULT_PROFILE = 'default_profile'
_TABLE_AUDIT_LOGS = 'audit_logs'
_TABLE_RADIUS_LOGS = 'radius_logs'
_VALID_CATEGORIES = frozenset({'check', 'reply'})
_SQL_CREATE_IP_LEASES = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_IP_LEASES} (\n    calling_station_id  TEXT PRIMARY KEY,\n    ip_address          TEXT NOT NULL,\n    created_at          TEXT NOT NULL\n);\n'
_SQL_CREATE_IP_POOLS = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_IP_POOLS} (\n    subnet      TEXT PRIMARY KEY,\n    created_at  TEXT NOT NULL\n);\n'
_SQL_CREATE_AUTHORIZED_NUMBERS = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_AUTHORIZED_NUMBERS} (\n    calling_station_id  TEXT PRIMARY KEY,\n    description         TEXT,\n    is_active           INTEGER NOT NULL DEFAULT 1,\n    created_at          TEXT NOT NULL\n);\n'
_SQL_CREATE_SERVER_SETTINGS = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_SERVER_SETTINGS} (\n    setting_key    TEXT PRIMARY KEY,\n    setting_value  TEXT NOT NULL\n);\n'
_SQL_CREATE_ADMIN_USERS = f"\nCREATE TABLE IF NOT EXISTS {_TABLE_ADMIN_USERS} (\n    username       TEXT PRIMARY KEY,\n    password_hash  TEXT NOT NULL,\n    role           TEXT NOT NULL DEFAULT 'moderator',\n    full_name      TEXT,\n    created_at     TEXT NOT NULL\n);\n"
_SQL_CREATE_USER_PROFILES = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_USER_PROFILES} (\n    calling_station_id  TEXT    NOT NULL,\n    category            TEXT    NOT NULL,\n    attr_name           TEXT    NOT NULL,\n    attr_value          TEXT    NOT NULL,\n    UNIQUE(calling_station_id, category, attr_name)\n);\n'
_SQL_CREATE_DEFAULT_PROFILE = f'\nCREATE TABLE IF NOT EXISTS {_TABLE_DEFAULT_PROFILE} (\n    category    TEXT    NOT NULL,\n    attr_name   TEXT    NOT NULL,\n    attr_value  TEXT    NOT NULL,\n    UNIQUE(category, attr_name)\n);\n'
_SQL_CREATE_AUDIT_LOGS = f"\nCREATE TABLE IF NOT EXISTS {_TABLE_AUDIT_LOGS} (\n    id          INTEGER PRIMARY KEY AUTOINCREMENT,\n    timestamp   TEXT NOT NULL,\n    username    TEXT NOT NULL,\n    ip_address  TEXT NOT NULL,\n    action      TEXT NOT NULL,\n    target      TEXT,\n    details     TEXT,\n    status      TEXT NOT NULL DEFAULT 'SUCCESS'\n);\n"
_SQL_CREATE_RADIUS_LOGS = f"\nCREATE TABLE IF NOT EXISTS {_TABLE_RADIUS_LOGS} (\n    id                  INTEGER PRIMARY KEY AUTOINCREMENT,\n    timestamp           TEXT NOT NULL,\n    nas_ip              TEXT,\n    calling_station_id  TEXT NOT NULL,\n    result              TEXT NOT NULL,\n    assigned_ip         TEXT,\n    rejection_reason    TEXT\n);\nCREATE INDEX IF NOT EXISTS idx_radius_logs_ts ON {_TABLE_RADIUS_LOGS}(timestamp);\nCREATE INDEX IF NOT EXISTS idx_radius_logs_cid ON {_TABLE_RADIUS_LOGS}(calling_station_id);\nCREATE INDEX IF NOT EXISTS idx_radius_logs_res ON {_TABLE_RADIUS_LOGS}(result);\n"
_TABLE_ACCOUNTING_SESSIONS = 'accounting_sessions'
_TABLE_NAS_WHITELIST = 'nas_whitelist'

_SQL_CREATE_ACCOUNTING_SESSIONS = f'''
CREATE TABLE IF NOT EXISTS {_TABLE_ACCOUNTING_SESSIONS} (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    acct_session_id     TEXT,
    calling_station_id  TEXT NOT NULL,
    nas_ip              TEXT,
    start_time          TEXT,
    stop_time           TEXT,
    session_duration    INTEGER DEFAULT 0,
    bytes_in            INTEGER DEFAULT 0,
    bytes_out           INTEGER DEFAULT 0,
    terminate_cause     TEXT,
    status              TEXT NOT NULL DEFAULT 'ACTIVE'
);
CREATE INDEX IF NOT EXISTS idx_acct_cid ON {_TABLE_ACCOUNTING_SESSIONS}(calling_station_id);
CREATE INDEX IF NOT EXISTS idx_acct_status ON {_TABLE_ACCOUNTING_SESSIONS}(status);
'''

_SQL_CREATE_NAS_WHITELIST = f'''
CREATE TABLE IF NOT EXISTS {_TABLE_NAS_WHITELIST} (
    ip_address   TEXT PRIMARY KEY,
    description  TEXT,
    created_at   TEXT NOT NULL
);
'''

class PersistenceManager:

    def __init__(self, db_path: str='radius.db') -> None:
        self.db_path: str = db_path
        self._lock: threading.Lock = threading.Lock()
        self._init_tables()
        logger.info("PersistenceManager baslatildi. Veritabani: '%s'", self.db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA journal_mode=WAL;')
            conn.execute('PRAGMA synchronous=NORMAL;')
            conn.execute('PRAGMA busy_timeout=5000;')
            conn.execute('PRAGMA cache_size=-64000;')
        except Exception as e:
            logger.debug('Pragma ayarlanamadi: %s', e)
        return conn

    def _init_tables(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(_SQL_CREATE_IP_LEASES)
                cursor.execute(_SQL_CREATE_IP_POOLS)
                cursor.execute(_SQL_CREATE_AUTHORIZED_NUMBERS)
                cursor.execute(_SQL_CREATE_SERVER_SETTINGS)
                cursor.execute(_SQL_CREATE_ADMIN_USERS)
                cursor.execute(_SQL_CREATE_USER_PROFILES)
                cursor.execute(_SQL_CREATE_DEFAULT_PROFILE)
                cursor.execute(_SQL_CREATE_AUDIT_LOGS)
                cursor.executescript(_SQL_CREATE_RADIUS_LOGS)
                cursor.executescript(_SQL_CREATE_ACCOUNTING_SESSIONS)
                cursor.executescript(_SQL_CREATE_NAS_WHITELIST)
                conn.commit()
                logger.debug('Veritabani tablolari dogrulandi/olusturuldu.')
            finally:
                conn.close()

    def _validate_category(self, category: str) -> None:
        if category not in _VALID_CATEGORIES:
            raise ValueError(f"Gecersiz attribute kategorisi: '{category}'. Gecerli degerler: {sorted(_VALID_CATEGORIES)}")

    def save_lease(self, calling_station_id: str, ip: str) -> None:
        from datetime import datetime, timezone
        simdi = datetime.now(timezone.utc).isoformat()
        sql = f'\n            INSERT OR REPLACE INTO {_TABLE_IP_LEASES}\n                (calling_station_id, ip_address, created_at)\n            VALUES (?, ?, ?)\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (calling_station_id, ip, simdi))
                conn.commit()
                logger.debug('IP kirasi kaydedildi: %s -> %s', calling_station_id, ip)
            finally:
                conn.close()

    def delete_lease(self, calling_station_id: str) -> None:
        sql = f'\n            DELETE FROM {_TABLE_IP_LEASES}\n            WHERE calling_station_id = ?\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (calling_station_id,))
                conn.commit()
                logger.debug('IP kirasi silindi: %s', calling_station_id)
            finally:
                conn.close()

    def load_all_leases(self) -> Dict[str, str]:
        sql = f'SELECT calling_station_id, ip_address FROM {_TABLE_IP_LEASES}'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        kiralar: Dict[str, str] = {satir['calling_station_id']: satir['ip_address'] for satir in satirlar}
        logger.debug('Tum IP kiraları yuklendi. Toplam: %d', len(kiralar))
        return kiralar

    def save_pool(self, subnet: str) -> None:
        from datetime import datetime, timezone
        simdi = datetime.now(timezone.utc).isoformat()
        sql = f'INSERT OR REPLACE INTO {_TABLE_IP_POOLS} (subnet, created_at) VALUES (?, ?)'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (subnet.strip(), simdi))
                conn.commit()
                logger.debug('IP havuzu kaydedildi: %s', subnet)
            finally:
                conn.close()

    def delete_pool(self, subnet: str) -> None:
        sql = f'DELETE FROM {_TABLE_IP_POOLS} WHERE subnet = ?'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (subnet.strip(),))
                conn.commit()
                logger.debug('IP havuzu silindi: %s', subnet)
            finally:
                conn.close()

    def load_all_pools(self) -> List[str]:
        sql = f'SELECT subnet FROM {_TABLE_IP_POOLS} ORDER BY rowid ASC'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
            finally:
                conn.close()
        pools = [r['subnet'] for r in rows]
        logger.debug('Tum IP havuzlari yuklendi. Toplam: %d', len(pools))
        return pools

    def save_authorized_number(self, calling_station_id: str, description: str='', is_active: bool=True) -> None:
        from datetime import datetime, timezone
        simdi = datetime.now(timezone.utc).isoformat()
        sql = f'\n            INSERT OR REPLACE INTO {_TABLE_AUTHORIZED_NUMBERS}\n                (calling_station_id, description, is_active, created_at)\n            VALUES (?, ?, ?, ?)\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (calling_station_id.strip(), description.strip(), 1 if is_active else 0, simdi))
                conn.commit()
                logger.debug('Yetkili numara kaydedildi: %s (%s)', calling_station_id, description)
            finally:
                conn.close()

    def delete_authorized_number(self, calling_station_id: str) -> None:
        sql = f'DELETE FROM {_TABLE_AUTHORIZED_NUMBERS} WHERE calling_station_id = ?'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (calling_station_id.strip(),))
                conn.commit()
                logger.debug('Yetkili numara silindi: %s', calling_station_id)
            finally:
                conn.close()

    def update_authorized_number_description(self, calling_station_id: str, description: str='') -> bool:
        sql = f'UPDATE {_TABLE_AUTHORIZED_NUMBERS} SET description = ? WHERE calling_station_id = ?'
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(sql, (str(description or '').strip(), str(calling_station_id).strip()))
                conn.commit()
                logger.debug('Yetkili numara aciklamasi guncellendi: %s -> %s', calling_station_id, description)
                return cur.rowcount > 0
            finally:
                conn.close()

    def load_all_authorized_numbers(self) -> List[Dict[str, Any]]:
        sql = f'SELECT calling_station_id, description, is_active, created_at FROM {_TABLE_AUTHORIZED_NUMBERS} ORDER BY rowid ASC'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
            finally:
                conn.close()
        return [{'calling_station_id': r['calling_station_id'], 'description': r['description'] or '', 'is_active': bool(r['is_active']), 'created_at': r['created_at']} for r in rows]

    DEFAULT_BRANDING = {
        'app_title_main': 'PYRADIUS AAA SYSTEM',
        'app_title_sub': 'Enterprise Server',
        'app_subtitle': 'APN / RADIUS AAA Portal',
        'app_login_title': 'Enterprise RADIUS Server',
        'app_icon': 'bi-shield-shaded',
        'app_logo_url': '',
        'app_favicon_url': '',
        'app_footer': 'PyRadius AAA Server &bull; RFC 2865 / RFC 2866 Standard Compliant &bull; Enterprise AAA & IPAM Platform'
    }

    def get_branding(self) -> Dict[str, str]:
        branding = {}
        for k, default_val in self.DEFAULT_BRANDING.items():
            val = self.load_setting(f'brand_{k}', default_val)
            branding[k] = val if val is not None else default_val
        # Support aliases
        branding['app_title_top'] = branding.get('app_title_main', 'PYRADIUS AAA SYSTEM')
        branding['app_logo_icon'] = branding.get('app_icon', 'bi-shield-shaded')
        branding['app_logo_image'] = branding.get('app_logo_url', '')
        branding['app_favicon'] = branding.get('app_favicon_url', '')
        return branding

    def save_branding(self, data: Dict[str, Any]) -> None:
        key_map = {
            'app_title_top': 'app_title_main',
            'app_logo_icon': 'app_icon',
            'app_logo_image': 'app_logo_url',
            'app_favicon': 'app_favicon_url'
        }
        for k, val in data.items():
            target_k = key_map.get(k, k)
            if target_k in self.DEFAULT_BRANDING:
                self.save_setting(f'brand_{target_k}', str(val).strip())

    def reset_branding(self) -> None:
        for k in self.DEFAULT_BRANDING:
            self.save_setting(f'brand_{k}', self.DEFAULT_BRANDING[k])

    def save_setting(self, key: str, value: str) -> None:
        sql = f'INSERT OR REPLACE INTO {_TABLE_SERVER_SETTINGS} (setting_key, setting_value) VALUES (?, ?)'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (key.strip(), str(value).strip()))
                conn.commit()
            finally:
                conn.close()

    def load_setting(self, key: str, default: Optional[str]=None) -> Optional[str]:
        sql = f'SELECT setting_value FROM {_TABLE_SERVER_SETTINGS} WHERE setting_key = ?'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (key.strip(),))
                row = cursor.fetchone()
            finally:
                conn.close()
        return row['setting_value'] if row else default

    def save_user(self, username: str, password_hash: str, role: str='operator', full_name: str='') -> None:
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        r = role.lower().strip()
        if r in ('operator', 'moderator'):
            role_clean = 'operator'
        elif r in ('admin', 'auditor', 'viewer'):
            role_clean = r
        else:
            role_clean = 'operator'
        sql = f'\n            INSERT OR REPLACE INTO {_TABLE_ADMIN_USERS}\n                (username, password_hash, role, full_name, created_at)\n            VALUES (?, ?, ?, ?, ?)\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (username.strip(), password_hash, role_clean, full_name.strip(), now))
                conn.commit()
                logger.debug('Kullanıcı kaydedildi: %s (Rol: %s)', username, role_clean)
            finally:
                conn.close()

    def delete_user(self, username: str) -> bool:
        sql = f'DELETE FROM {_TABLE_ADMIN_USERS} WHERE username = ?'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (username.strip(),))
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        sql = f'SELECT username, password_hash, role, full_name, created_at FROM {_TABLE_ADMIN_USERS} WHERE username = ?'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (username.strip(),))
                row = cursor.fetchone()
            finally:
                conn.close()
        if row:
            return {'username': row['username'], 'password_hash': row['password_hash'], 'role': row['role'], 'full_name': row['full_name'] or '', 'created_at': row['created_at']}
        return None

    def load_all_users(self) -> List[Dict[str, Any]]:
        sql = f'SELECT username, password_hash, role, full_name, created_at FROM {_TABLE_ADMIN_USERS} ORDER BY rowid ASC'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
            finally:
                conn.close()
        return [{'username': r['username'], 'password_hash': r['password_hash'], 'role': r['role'], 'full_name': r['full_name'] or '', 'created_at': r['created_at']} for r in rows]

    def save_user_profile(self, calling_station_id: str, category: str, attrs: Dict[str, Any]) -> None:
        self._validate_category(category)
        if not attrs:
            logger.debug("Kullanici '%s' icin bos attrs verildi, atlaniyor.", calling_station_id)
            return
        sql = f'\n            INSERT OR REPLACE INTO {_TABLE_USER_PROFILES}\n                (calling_station_id, category, attr_name, attr_value)\n            VALUES (?, ?, ?, ?)\n        '
        satirlar = [(calling_station_id, category, str(ad), str(deger)) for ad, deger in attrs.items()]
        with self._lock:
            conn = self._connect()
            try:
                conn.executemany(sql, satirlar)
                conn.commit()
                logger.debug("Kullanici '%s' [%s] profili guncellendi. %d attribute kaydedildi.", calling_station_id, category, len(attrs))
            finally:
                conn.close()

    def delete_user_profile(self, calling_station_id: str) -> None:
        sql = f'\n            DELETE FROM {_TABLE_USER_PROFILES}\n            WHERE calling_station_id = ?\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (calling_station_id,))
                conn.commit()
                logger.debug("Kullanici '%s' tum profil attributelari silindi.", calling_station_id)
            finally:
                conn.close()

    def load_all_user_profiles(self) -> Dict[str, Dict[str, Dict[str, str]]]:
        sql = f'\n            SELECT calling_station_id, category, attr_name, attr_value\n            FROM {_TABLE_USER_PROFILES}\n        '
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        profiller: Dict[str, Dict[str, Dict[str, str]]] = {}
        for satir in satirlar:
            csid = satir['calling_station_id']
            kategori = satir['category']
            ad = satir['attr_name']
            deger = satir['attr_value']
            if csid not in profiller:
                profiller[csid] = {'check': {}, 'reply': {}}
            if kategori in _VALID_CATEGORIES:
                profiller[csid][kategori][ad] = deger
        logger.debug('Tum kullanici profilleri yuklendi. Toplam kullanici: %d', len(profiller))
        return profiller

    def save_default_profile(self, category: str, attrs: Dict[str, Any], replace: bool = True) -> None:
        self._validate_category(category)
        with self._lock:
            conn = self._connect()
            try:
                if replace:
                    conn.execute(f"DELETE FROM {_TABLE_DEFAULT_PROFILE} WHERE category = ?", (category,))
                if attrs:
                    sql = f'''
                        INSERT OR REPLACE INTO {_TABLE_DEFAULT_PROFILE}
                            (category, attr_name, attr_value)
                        VALUES (?, ?, ?)
                    '''
                    satirlar = [(category, str(ad), str(deger)) for ad, deger in attrs.items()]
                    conn.executemany(sql, satirlar)
                conn.commit()
                logger.debug('DEFAULT profil [%s] kaydedildi. %d attribute.', category, len(attrs) if attrs else 0)
            finally:
                conn.close()

    def load_default_profile(self) -> Dict[str, Dict[str, str]]:
        sql = f'\n            SELECT category, attr_name, attr_value\n            FROM {_TABLE_DEFAULT_PROFILE}\n        '
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        varsayilan: Dict[str, Dict[str, str]] = {'check': {}, 'reply': {}}
        for satir in satirlar:
            kategori = satir['category']
            ad = satir['attr_name']
            deger = satir['attr_value']
            if kategori in _VALID_CATEGORIES:
                varsayilan[kategori][ad] = deger
        logger.debug('DEFAULT profil yuklendi. Check: %d attr, Reply: %d attr.', len(varsayilan['check']), len(varsayilan['reply']))
        return varsayilan

    def delete_default_attribute(self, category: str, attr_name: str) -> None:
        self._validate_category(category)
        sql = f'DELETE FROM {_TABLE_DEFAULT_PROFILE} WHERE category = ? AND attr_name = ?'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (category, str(attr_name)))
                conn.commit()
                logger.info("DEFAULT profilden [%s] '%s' attribute silindi.", category, attr_name)
            finally:
                conn.close()

    def delete_user_attribute(self, calling_station_id: str, category: str, attr_name: str) -> None:
        self._validate_category(category)
        sql = f'DELETE FROM {_TABLE_USER_PROFILES} WHERE calling_station_id = ? AND category = ? AND attr_name = ?'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (str(calling_station_id), category, str(attr_name)))
                conn.commit()
                logger.info("Kullanici '%s' profilinden [%s] '%s' silindi.", calling_station_id, category, attr_name)
            finally:
                conn.close()

    def checkpoint(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute('PRAGMA wal_checkpoint(TRUNCATE);')
                conn.commit()
                logger.debug('WAL checkpoint tamamlandi.')
            except Exception as e:
                logger.warning('WAL checkpoint sirasinda uyari: %s', e)
            finally:
                conn.close()

    def backup_database(self, target_dir: str='backups', filename: Optional[str]=None) -> str:
        import os
        from datetime import datetime
        os.makedirs(target_dir, exist_ok=True)
        if not filename:
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'radius_backup_{ts}.db'
        target_path = os.path.join(target_dir, filename)
        with self._lock:
            src_conn = self._connect()
            try:
                dest_conn = sqlite3.connect(target_path)
                with dest_conn:
                    src_conn.backup(dest_conn, pages=100)
                dest_conn.close()
                logger.info('[YEDEK] Canli veritabani yedegi basariyla alindi: %s', target_path)
            finally:
                src_conn.close()
        self.cleanup_old_backups(target_dir=target_dir, keep_count=14)
        return target_path

    def cleanup_old_backups(self, target_dir: str='backups', keep_count: int=14) -> None:
        import os
        import glob
        if not os.path.exists(target_dir):
            return
        files = glob.glob(os.path.join(target_dir, 'radius_backup_*.db'))
        files.sort(key=os.path.getmtime, reverse=True)
        for old_file in files[keep_count:]:
            try:
                os.remove(old_file)
                logger.info('[YEDEK] Eski yedek silindi: %s', old_file)
            except Exception as e:
                logger.warning('Eski yedek silinemedi: %s (%s)', old_file, e)

    def list_backups(self, target_dir: str='backups') -> List[Dict[str, Any]]:
        import os
        import glob
        from datetime import datetime
        if not os.path.exists(target_dir):
            return []
        files = glob.glob(os.path.join(target_dir, 'radius_backup_*.db'))
        files.sort(key=os.path.getmtime, reverse=True)
        result = []
        for f in files:
            stat = os.stat(f)
            result.append({'filename': os.path.basename(f), 'path': os.path.abspath(f), 'size_bytes': stat.st_size, 'size_kb': round(stat.st_size / 1024, 1), 'created_at': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')})
        return result

    def log_audit(self, username: str, action: str, details: str, target: Optional[str]=None, ip_address: Optional[str]=None, status: str='SUCCESS') -> None:
        from datetime import datetime
        simdi = datetime.now().astimezone().isoformat()
        clean_user = str(username or 'sistem').strip()
        clean_ip = str(ip_address or '-').strip()
        clean_action = str(action).strip().upper()
        clean_details = str(details or '').strip()
        clean_target = str(target or '-').strip()
        clean_status = str(status or 'SUCCESS').strip().upper()
        sql = f'\n            INSERT INTO {_TABLE_AUDIT_LOGS}\n                (timestamp, username, ip_address, action, target, details, status)\n            VALUES (?, ?, ?, ?, ?, ?, ?)\n        '
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (simdi, clean_user, clean_ip, clean_action, clean_target, clean_details, clean_status))
                conn.commit()
                logger.info('[DENETİM İZİ] Kullanıcı: %s | Eylem: %s | Hedef: %s | Detay: %s', clean_user, clean_action, clean_target, clean_details)
            finally:
                conn.close()

    def list_audit_logs(self, limit: int=200, action_filter: Optional[str]=None, username_filter: Optional[str]=None) -> List[Dict[str, Any]]:
        conditions = []
        params = []
        if action_filter and action_filter != 'ALL':
            conditions.append('action = ?')
            params.append(str(action_filter).upper().strip())
        if username_filter and username_filter != 'ALL':
            conditions.append('username = ?')
            params.append(str(username_filter).strip())
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ''
        sql = f'\n            SELECT id, timestamp, username, ip_address, action, target, details, status\n            FROM {_TABLE_AUDIT_LOGS}\n            {where_clause}\n            ORDER BY id DESC\n            LIMIT ?\n        '
        params.append(limit)
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, tuple(params))
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        return [{'id': satir['id'], 'timestamp': satir['timestamp'], 'username': satir['username'], 'ip_address': satir['ip_address'], 'action': satir['action'], 'target': satir['target'], 'details': satir['details'], 'status': satir['status']} for satir in satirlar]

    def list_audit_logs_paged(self, page: int=1, page_size: int=25, action_filter: Optional[str]=None, username_filter: Optional[str]=None, search_query: Optional[str]=None) -> Dict[str, Any]:
        conditions = []
        params = []
        if action_filter and action_filter != 'ALL':
            conditions.append('action = ?')
            params.append(str(action_filter).upper().strip())
        if username_filter and username_filter != 'ALL':
            conditions.append('username = ?')
            params.append(str(username_filter).strip())
        if search_query:
            sq = f'%{search_query.strip()}%'
            conditions.append('(username LIKE ? OR target LIKE ? OR details LIKE ? OR ip_address LIKE ? OR action LIKE ?)')
            params.extend([sq, sq, sq, sq, sq])
        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ''
        count_sql = f'SELECT COUNT(*) AS total FROM {_TABLE_AUDIT_LOGS} {where_clause}'
        page = max(1, int(page))
        page_size = max(5, min(5000, int(page_size)))
        offset = (page - 1) * page_size
        sql = f'\n            SELECT id, timestamp, username, ip_address, action, target, details, status\n            FROM {_TABLE_AUDIT_LOGS}\n            {where_clause}\n            ORDER BY id DESC\n            LIMIT ? OFFSET ?\n        '
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(count_sql, tuple(params))
                total_count = cursor.fetchone()['total']
                query_params = list(params) + [page_size, offset]
                cursor = conn.execute(sql, tuple(query_params))
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        total_pages = (total_count + page_size - 1) // page_size if total_count > 0 else 1
        logs = [{'id': satir['id'], 'timestamp': satir['timestamp'], 'username': satir['username'], 'ip_address': satir['ip_address'], 'action': satir['action'], 'target': satir['target'], 'details': satir['details'], 'status': satir['status']} for satir in satirlar]
        return {'logs': logs, 'total_count': total_count, 'page': page, 'page_size': page_size, 'total_pages': total_pages, 'has_prev': page > 1, 'has_next': page < total_pages}

    def export_audit_logs_csv(self, limit: int=1000) -> str:
        import io
        import csv
        logs = self.list_audit_logs(limit=limit)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=';')
        writer.writerow(['ID', 'Zaman', 'Kullanici', 'IP Adresi', 'Eylem', 'Hedef', 'Detay', 'Durum'])
        for l in logs:
            writer.writerow([l['id'], l['timestamp'], l['username'], l['ip_address'], l['action'], l['target'], l['details'], l['status']])
        return out.getvalue()

    def save_radius_log(self, timestamp: str, nas_ip: str, calling_station_id: str, result: str, assigned_ip: Optional[str]=None, rejection_reason: Optional[str]=None) -> int:
        sql = f'\n            INSERT INTO {_TABLE_RADIUS_LOGS} (timestamp, nas_ip, calling_station_id, result, assigned_ip, rejection_reason)\n            VALUES (?, ?, ?, ?, ?, ?)\n        '
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(sql, (timestamp, nas_ip, str(calling_station_id), str(result), assigned_ip, rejection_reason))
                conn.commit()
                return cursor.lastrowid
            finally:
                conn.close()

    def load_recent_radius_logs(self, limit: int=2000) -> list:
        sql = f'''
            SELECT r.id, r.timestamp, r.nas_ip, r.calling_station_id,
                   COALESCE(a.description, '') AS description,
                   r.result, r.assigned_ip, r.rejection_reason
            FROM {_TABLE_RADIUS_LOGS} r
            LEFT JOIN {_TABLE_AUTHORIZED_NUMBERS} a
                ON r.calling_station_id = a.calling_station_id
            ORDER BY r.id DESC
            LIMIT ?
        '''
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (limit,))
                satirlar = cursor.fetchall()
            finally:
                conn.close()
        return [{'id': s['id'], 'timestamp': s['timestamp'], 'nas_ip': s['nas_ip'], 'calling_station_id': s['calling_station_id'], 'description': s['description'] or '', 'result': s['result'], 'assigned_ip': s['assigned_ip'], 'rejection_reason': s['rejection_reason']} for s in satirlar]

    def export_radius_logs_csv(self, limit: int=5000) -> str:
        import io
        import csv
        logs = self.load_recent_radius_logs(limit=limit)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=';')
        writer.writerow(['ID', 'Zaman Damgasi', 'NAS IP', 'Calling-Station-ID', 'Aciklama', 'Sonuc', 'Atanan IP', 'Red Sebebi'])
        for l in logs:
            writer.writerow([l['id'], l['timestamp'], l['nas_ip'], l['calling_station_id'], l.get('description', ''), l['result'], l['assigned_ip'] or '', l['rejection_reason'] or ''])
        return out.getvalue()

    def get_radius_log_counts(self) -> Dict[str, int]:
        sql = f'SELECT result, COUNT(*) AS cnt FROM {_TABLE_RADIUS_LOGS} GROUP BY result'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
            finally:
                conn.close()
        res = {'total': 0, 'accept': 0, 'reject': 0}
        for r in rows:
            cnt = int(r['cnt'])
            res['total'] += cnt
            res_type = str(r['result']).upper()
            if res_type == 'ACCEPT':
                res['accept'] += cnt
            elif res_type == 'REJECT':
                res['reject'] += cnt
        return res

    def count_radius_logs(self) -> int:
        sql = f'SELECT COUNT(*) AS total FROM {_TABLE_RADIUS_LOGS}'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                return cursor.fetchone()['total']
            finally:
                conn.close()

    def clear_radius_logs(self) -> int:
        """Tüm RADIUS erişim ve AAA loglarını veritabanından kalıcı olarak temizler."""
        sql = f'DELETE FROM {_TABLE_RADIUS_LOGS}'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(sql)
                deleted = cursor.rowcount
                conn.commit()
                return deleted
            finally:
                conn.close()

    def save_accounting_start(self, calling_station_id: str, acct_session_id: str = '',
                              nas_ip: str = '', start_time: str = '') -> int:
        """Yeni bir accounting oturumu başlatır."""
        from datetime import datetime, timezone
        if not start_time:
            start_time = datetime.now(timezone.utc).isoformat()
        sql = f'''
            INSERT INTO {_TABLE_ACCOUNTING_SESSIONS}
                (acct_session_id, calling_station_id, nas_ip, start_time, status)
            VALUES (?, ?, ?, ?, 'ACTIVE')
        '''
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (acct_session_id, calling_station_id, nas_ip, start_time))
                conn.commit()
                return cursor.lastrowid
            finally:
                conn.close()

    def save_accounting_stop(self, calling_station_id: str, acct_session_id: str = '',
                             stop_time: str = '', session_duration: int = 0,
                             bytes_in: int = 0, bytes_out: int = 0,
                             terminate_cause: str = '') -> None:
        """Bir accounting oturumunu kapatır."""
        from datetime import datetime, timezone
        if not stop_time:
            stop_time = datetime.now(timezone.utc).isoformat()
        sql = f'''
            UPDATE {_TABLE_ACCOUNTING_SESSIONS}
            SET stop_time = ?, session_duration = ?, bytes_in = ?,
                bytes_out = ?, terminate_cause = ?, status = 'STOPPED'
            WHERE calling_station_id = ? AND status = 'ACTIVE'
        '''
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (stop_time, session_duration, bytes_in, bytes_out,
                                   terminate_cause, calling_station_id))
                conn.commit()
            finally:
                conn.close()

    def get_active_accounting_sessions(self) -> List[Dict]:
        """Aktif accounting oturumlarını döndürür."""
        sql = f"SELECT * FROM {_TABLE_ACCOUNTING_SESSIONS} WHERE status = 'ACTIVE' ORDER BY start_time DESC"
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def get_hourly_stats(self, hours: int = 24) -> List[Dict]:
        """Son N saatin saatlik ACCEPT/REJECT dağılımını döndürür."""
        sql = f'''
            SELECT
                strftime('%Y-%m-%dT%H:00:00', timestamp) AS hour_bucket,
                SUM(CASE WHEN result = 'ACCEPT' THEN 1 ELSE 0 END) AS accept_count,
                SUM(CASE WHEN result = 'REJECT' THEN 1 ELSE 0 END) AS reject_count,
                COUNT(*) AS total_count
            FROM {_TABLE_RADIUS_LOGS}
            WHERE timestamp >= datetime('now', '-{hours} hours')
            GROUP BY hour_bucket
            ORDER BY hour_bucket ASC
        '''
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def get_top_devices(self, limit: int = 10, hours: int = 24) -> List[Dict]:
        """Son N saatte en fazla istek atan cihazları döndürür."""
        sql = f'''
            SELECT
                r.calling_station_id,
                COALESCE(a.description, '') AS description,
                COUNT(*) AS total_requests,
                SUM(CASE WHEN r.result = 'ACCEPT' THEN 1 ELSE 0 END) AS accept_count,
                SUM(CASE WHEN r.result = 'REJECT' THEN 1 ELSE 0 END) AS reject_count,
                MAX(r.timestamp) AS last_seen,
                MAX(r.assigned_ip) AS last_ip
            FROM {_TABLE_RADIUS_LOGS} r
            LEFT JOIN {_TABLE_AUTHORIZED_NUMBERS} a
                ON r.calling_station_id = a.calling_station_id
            WHERE r.timestamp >= datetime('now', '-{hours} hours')
            GROUP BY r.calling_station_id
            ORDER BY total_requests DESC
            LIMIT ?
        '''
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (limit,))
                rows = cursor.fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def get_least_devices(self, limit: int = 10, hours: Optional[int] = None) -> List[Dict]:
        """Tüm zamanlarda hiç istek atmayanlar (0 istek) dahil en az istek atan cihazları döndürür."""
        join_cond = "ON c.calling_station_id = r.calling_station_id"
        if hours:
            join_cond += f" AND r.timestamp >= datetime('now', '-{int(hours)} hours')"
        sql = f'''
            SELECT
                c.calling_station_id,
                COALESCE(a.description, '') AS description,
                COUNT(r.id) AS total_requests,
                COALESCE(SUM(CASE WHEN r.result = 'ACCEPT' THEN 1 ELSE 0 END), 0) AS accept_count,
                COALESCE(SUM(CASE WHEN r.result = 'REJECT' THEN 1 ELSE 0 END), 0) AS reject_count,
                MAX(r.timestamp) AS last_seen,
                COALESCE(MAX(r.assigned_ip), l.ip_address) AS last_ip
            FROM (
                SELECT calling_station_id FROM {_TABLE_AUTHORIZED_NUMBERS}
                UNION
                SELECT calling_station_id FROM {_TABLE_IP_LEASES}
                UNION
                SELECT DISTINCT calling_station_id FROM {_TABLE_RADIUS_LOGS}
            ) c
            LEFT JOIN {_TABLE_RADIUS_LOGS} r
                {join_cond}
            LEFT JOIN {_TABLE_AUTHORIZED_NUMBERS} a
                ON c.calling_station_id = a.calling_station_id
            LEFT JOIN {_TABLE_IP_LEASES} l
                ON c.calling_station_id = l.calling_station_id
            GROUP BY c.calling_station_id
            ORDER BY total_requests ASC, COALESCE(last_seen, '') ASC, c.calling_station_id ASC
            LIMIT ?
        '''
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, (limit,))
                rows = cursor.fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def save_nas(self, ip_address: str, description: str = '') -> None:
        """NAS cihazını kayıt eder."""
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        sql = f'INSERT OR REPLACE INTO {_TABLE_NAS_WHITELIST} (ip_address, description, created_at) VALUES (?, ?, ?)'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (ip_address.strip(), description.strip(), now))
                conn.commit()
            finally:
                conn.close()

    def delete_nas(self, ip_address: str) -> None:
        """NAS cihazını siler."""
        sql = f'DELETE FROM {_TABLE_NAS_WHITELIST} WHERE ip_address = ?'
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(sql, (ip_address.strip(),))
                conn.commit()
            finally:
                conn.close()

    def load_all_nas(self) -> List[Dict]:
        """Tüm NAS cihazlarını listeler."""
        sql = f'SELECT ip_address, description, created_at FROM {_TABLE_NAS_WHITELIST} ORDER BY created_at DESC'
        with self._lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql)
                rows = cursor.fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def __repr__(self) -> str:
        return f'PersistenceManager(db_path={self.db_path!r})'
